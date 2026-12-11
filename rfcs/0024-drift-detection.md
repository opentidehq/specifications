# RFC 0024: Drift detection

- **RFC:** 0024
- **Title:** Drift detection: reconciling tenants with the repository
- **Author:** opentide maintainers
- **Status:** accepted
- **Accepted:** 2026-12-11
- **Created:** 2026-12-09
- **Issue:** [opentidehq/specifications#123](https://github.com/opentidehq/specifications/issues/123)
- **PR:** [#124](https://github.com/opentidehq/specifications/pull/124)
- **Related:** [RFC 0010](0010-deployment-external-ids.md) (deployment state: the vendor ids drift reads), [RFC 0023](0023-backtesting-and-alert-budgets.md) (backtesting: the other read-only tenant check, and the CI conventions this shares), the platform RFCs [0007](0007-elastic-security-platform.md), [0014](0014-sysdig-falco-platform.md) to [0019](0019-google-secops-yara-l.md), [0021](0021-defender-graph-beta-detection-rules.md) and [0022](0022-datadog-cloud-siem-platform.md) (the blocks drift compiles and reads back)
- **Implementation:** a prototype on opentidehq/opentide branch `claude/charming-newton-j36p29`, named `opentide hygiene` there: the command, the JSON and Markdown reports, `setup ci --hygiene`, and read-backs for Sentinel, Elastic and Datadog. This RFC renames it `opentide drift`.

This RFC is **accepted**. The specs it names in [Affected specs](#1-affected-specs) landed with it: [`specs/drift.md`](../specs/drift.md) 1.0, platforms 1.16, workspace 1.8, deployment-state 1.15 and configuration 1.2, with the fixtures under `fixtures/drift/` and `scripts/test_rfc_0024.py`. Where this RFC and the spec differ, the spec is normative.

**Decided on acceptance.** The comparison is not a second profile kept beside each deploy: it **is** each platform's deploy unchanged check (section 4.1), called by drift, so a profile (4.3) describes what that check absorbs rather than a separate table to keep in step. A difference names the path at the depth that check compares (an owned property for Datadog, a member of `properties` for Sentinel, a top-level field for Elastic). Sentinel's and Elastic's deploys already replace the whole rule and compare every held member (defect 4 of 11.2 is fixed), so their `drift` capability is `yes` with Datadog's.

Research was done on 2026-12-09 against:

- the vendors' public API references for the read endpoint of each of the fourteen built-in platforms;
- opentide's connectors at the prototype's base: each deploy's read-before-write check (opentide#1711), which already decides when a rule is unchanged.

A fact the sources did not settle is marked **(unverified)**. Each is listed in [Unresolved questions](#unresolved-questions).

## Summary

Rules drift from the repository between deploys, and no push or pull request shows it. Typical causes:

- a rule edited, disabled or deleted in a console;
- a `REMOVED` rule still running;
- a deploy that failed part way.

**`opentide drift`** reads each rule back from every tenant it deploys to and reports every difference. It only reads, never writes.

- **One definition.** A rule is **in sync** on a tenant exactly when the next `opentide deploy` would send it nothing. Every deploy already reads a rule before writing it, and skips the write when the tenant holds what it would send. Drift reuses that comparison, written down per platform as a **profile**. Drift and deploy therefore cannot disagree on whether a rule changed.
- **Not a raw JSON diff.** What a deploy sends is not what the platform returns. The server writes its own fields, fills defaults, rewrites durations and sorts lists. The profile names each of those differences, so they are not reported as drift.
- **States.** Each rule on each tenant gets one state:
  - `in_sync`;
  - `inflight`: a staging tenant holds an open pull request's last deploy;
  - drift: `drifted`, `missing`, `lingering`, `not_deployed`;
  - not compared: `unreadable`, `not_reached`, `unsupported`.

  A rule that was not compared is never reported as in sync.
- **Inflight.** Tenants that accept `PREVIEW` hold what the last pull request deployed. Drift reads `.opentide/inflight/`, so that version is reconciled rather than reported as drift. Production tenants never take a shard.
- **Reports.** `--json` for machines. `--format markdown` writes a report ready to be an issue body.
- **CI.** `opentide setup ci --drift` adds a nightly job on the default branch, never on a push or a pull request. It is scoped by strategy, platform and tenant, waits for any deploy in progress, and keeps one issue open while a tenant is out of step.

```text
opentide drift --strategy RELEASE --format markdown --output opentide-reports/drift.md
```

## Motivation

- **Consoles are writable.** Every platform lets an analyst edit, disable or delete a rule in its UI. Some tune a noisy rule at 3 a.m. Some platforms disable a rule themselves: Defender's `autoDisabled`, Exabeam's `autoDisabled`. The repository keeps saying the rule is live.
- **Deploys fail part way.** A deploy that times out after updating half the tenants leaves the rest on the old version. The production write-back keeps the ids it recorded, but nothing reports the rules it never reached.
- **Deletion is a promise.** A rule moved to `REMOVED` is deleted on the next `RELEASE` deploy of that rule. If that deploy failed, or the rule was re-created by hand, it runs on with no owner.
- **Lost state.** On platforms whose tenants assign rule ids, a lost deployment-state shard means the next deploy creates a duplicate. Today nothing tells the team before that deploy.
- **Audits.** Detection-as-code is only true if the code is what runs. An auditor's question, "is production what is in git?", has no answer today short of redeploying everything.

A redeploy is not the answer. It overwrites a console fix that may have been right, sends every rule, and hits `max_changed_rules`. Drift tells the team what differs, so a person decides whether to deploy, revert the console change, or take it into the repository.

## Detailed design

### 1. Affected specs

These landed in one PR with their fixtures:

| Path | Change |
|------|--------|
| `specs/drift.md` (new, 1.0) | Everything below that is normative: the definition (4), the expectation (5), the states (6), inflight reconciliation (7), the report model and exit codes (8), read-only and redaction (9). |
| `specs/platforms/index.md` (1.16) | A `drift` column in the capability matrix: `yes` or `no` per platform (11), beside deploy and query validation. |
| `specs/workspace.md` (1.8) | Inflight shards gain a second consumer: drift on tenants that accept `PREVIEW` (7). The CI jobs table gains `drift` (10). |
| `specs/deployment-state.md` (1.15) | Drift is a read-only consumer of bindings. It never writes a shard, and a missing binding is `not_deployed` (6). |
| `specs/configuration.md` (1.2) | The `drift` options of the generated pipeline (10.2). No new configuration file. |
| `SPECS.md`, `CHANGELOG.md` | The new spec and the minor bumps above. |

- **Schema IDs.** No `metadata.schema` changes. No object, platform block or vocabulary changes: drift reads blocks as they are.
- **Fixtures.** `fixtures/drift/<platform>/` for each platform with a read-back. Each holds:
  - a compiled body;
  - a held body for every difference class of section 4.3;
  - the expected `differences`.

  `scripts/test_rfc_0024.py` checks that each held body yields exactly its expected differences, through `scripts/drift_fixtures.py`, a reference model of the three checks; opentide's parity test runs the same fixtures through the connectors' own checks.

The normative core that `specs/drift.md` states, in RFC 2119 terms:

- An implementation MUST NOT create, update, enable, disable or delete anything on a tenant while detecting drift.
- A rule MUST be reported `in_sync` on a tenant only when its deploy, run now with the same strategy, would send that tenant nothing for it.
- For a platform with a drift read-back, the comparison MUST agree with that platform's deploy unchanged check on every fixture. The comparison is equal when the deploy would skip the write, and different otherwise.
- A rule that was not read, or whose platform has no read-back, MUST NOT be reported `in_sync`. It MUST be counted under its own state.
- A tenant that accepts only `RELEASE` MUST be compared with committed objects alone. An inflight shard MUST NOT be applied to it.
- A report MUST NOT print a field that the platform's profile marks secret. Values MUST be cut at a fixed length.
- Dry-run placeholders (send-time values, tenant reads) MUST NOT be compared as literal text.

### 2. Terminology

| Term | Meaning |
|------|---------|
| **Expected body** | What a deploy would send for a rule to a tenant: the dry run's compiled body, after that tenant's modifiers. |
| **Held body** | What the tenant returns when the rule is read by its id. |
| **Remote id** | The id the rule has on the tenant: the binding in deployment state on platforms that assign ids, otherwise the id opentide derives (the uuid, `opentide-<uuid>`, the saved search name). |
| **Profile** | One platform's rules for comparing an expected and a held body (4.3). |
| **Difference** | One path whose values differ: `changed`, `missing` (sent but not held) or `added` (held but not sent), with both values. |
| **Read-back** | A platform's implementation of reading one rule by its remote id. |
| **Inflight shard** | `.opentide/inflight/<uuid>.json`, an open pull request's version of an object ([workspace](../specs/workspace.md#inflight-preview-shards)). |

### 3. Scope

**In 1.0:**

- `opentide drift` over every rule the repository deploys, or one platform, strategy or tenant.
- Read-backs for Sentinel, Elastic and Datadog, with parity fixtures. The other built-in platforms are `unsupported` until their read-back lands (11).
- Inflight reconciliation on tenants that accept `PREVIEW`.
- JSON and Markdown reports; the nightly job in `opentide setup ci` (GitHub, GitLab, Azure).

**Out of 1.0:**

- **Unmanaged rules**, on the tenant but not in the repository. They need list endpoints and an ownership marker per platform (11), and a policy for rules nobody claims. That is a later version (unresolved question 3).
- **Fixing drift.** Drift reports; a person decides. `opentide deploy` remains the only writer.
- **Objects other than rules**: exception lists, notification channels, Sysdig policies, Carbon Black watchlists as a whole. Drift compares only the rule and the fields opentide sends.
- **Plugin platforms.** A plugin may implement the read-back later (11.3).

### 4. The comparison

#### 4.1 One definition

A rule is in sync on a tenant exactly when the next deploy would send it nothing. That definition already exists in code: every built-in deploy reads a rule before writing it, and skips the write when the tenant holds what it would send. Drift makes that comparison explicit and shared:

```text
expected = dry_run(rule, tenant)          # the body deploy would send
held     = read_back(platform, tenant, remote_id)
diff     = compare(expected, held, profile(platform))
in_sync  ⇔ diff = ∅  ⇔  deploy would skip the write
```

The last equivalence is the parity requirement (1). Each platform with a read-back has a fixture per difference class (4.3) and a test that runs both the deploy's unchanged check and drift's comparison on it. A change to the deploy's comparison that drift does not follow fails the test.

#### 4.2 Why not a raw diff

The Sentinel body a deploy sends, and what ARM returns after an unchanged deploy and one edit in the portal:

```json
{"kind": "Scheduled", "properties": {"displayName": "Suspicious LSASS access", "enabled": true,
  "queryFrequency": "PT01H00M00S", "queryPeriod": "P1D", "severity": "High"}}
```

```json
{"id": "/subscriptions/…/alertRules/7f1c…", "etag": "\"3c00a1f2-0000…\"", "kind": "Scheduled",
 "properties": {"displayName": "Suspicious LSASS access", "enabled": false,
  "queryFrequency": "PT1H", "queryPeriod": "PT24H", "severity": "High",
  "triggerThreshold": 0, "lastModifiedUtc": "2026-12-08T21:14:03Z"}}
```

A raw diff reports six differences. One is drift: `properties.enabled`.

#### 4.3 Profiles

A profile is data, declared beside the platform's deploy:

| Field | Difference it absorbs | Example |
|-------|-----------------------|---------|
| `owned` | Only these top-level keys are compared; the rest belong to the tenant. An owned key the repository does not send must hold its default. | Datadog `OWNED`: `filters` and `thirdPartyCases` are the tenant's |
| `server` | Paths the server writes, ignored. `[]` stands for any list index. | ARM `etag`, `systemData`, `properties.lastModifiedUtc`; Kibana `revision`, `updated_at`, `created_by` |
| `default` | A path missing from the expected body equals the platform's default. | Sentinel `triggerThreshold: 0`, `groupByEntities: []`; Kibana `max_signals: 100` |
| `durations` | Compared in seconds. | `PT01H00M00S` = `PT1H`; `P1D` = `PT24H`; Kibana `5m` = `300s` |
| `sets` | Compared as sets of canonical values. | Datadog `tags` |
| `trim_end` | Trailing whitespace ignored in strings. | A query saved from a console with a trailing newline |
| `report_added` | Whether a held field the repository does not send is drift. On for platforms whose deploy replaces the whole rule; off where the tenant owns the rest. | Off for Datadog |
| `secrets` | Paths never printed, compared by value only. | Splunk `action.*` credentials |

Numbers compare by value (`5` = `5.0`). Values the deploy copies from the tenant before writing, such as Kibana `exceptions_list` and `actions`, are copied the same way before comparing.

#### 4.4 Placeholders

A dry run cannot know some values without a tenant:

- `<send-time:…>`: computed when the request is sent;
- `<tenant-read:…>`: read from the tenant first, such as Graylog notification ids resolved from aliases;
- `<tenant:…>`: tenant settings.

In 1.0 a path holding a placeholder is not compared. In a later version, drift compiles with the tenant's reads so that those paths compare too (unresolved question 1).

### 5. The expectation

- **Which rules.** Drift runs the dry run of `opentide deploy --all --strategy PREVIEW --strategy RELEASE`, with deprecated rules kept. Each change it lists is one expectation: platform, tenant, uuid, status and action.
- **Present or absent.** An action that deploys or disables expects the rule `Present`, with `enabled` as the action says. An action that deletes (status strategy `DELETION`) expects it `Absent`.
- **Remote id.** On platforms whose tenants assign ids, the binding from [deployment state](../specs/deployment-state.md). Elsewhere, the id opentide derives.
- **No binding.** A rule to deploy whose platform assigns ids and which has no binding on the tenant is `not_deployed`; nothing is read. A rule to disable or delete with no binding is skipped: there is nothing to find.
- **Scope.** `--strategy` limits the expectations to the tenants that accept that strategy, as `deploy` does. `--platform` and `--tenant` narrow further.

### 6. States

| State | Meaning | Drift |
|-------|---------|:-----:|
| `in_sync` | The next deploy would send nothing. | no |
| `inflight` | On a tenant that accepts `PREVIEW`, the held body matches an inflight shard's version (7). | no |
| `drifted` | Present, but a compared path differs, `enabled` included. | yes |
| `missing` | Expected present, absent on the tenant. | yes |
| `lingering` | Expected absent (`DELETION`), still present. | yes |
| `not_deployed` | No binding on a platform that assigns ids: never deployed, or its state was lost. | yes |
| `unreadable` | The tenant answered but refused the read, or sent a body that could not be parsed. | not compared |
| `not_reached` | A credential is unset or the tenant did not answer. | not compared |
| `unsupported` | The platform has no read-back. | not compared |

`drifted` carries its differences. `unreadable` and `not_reached` carry the reason, with secrets redacted.

### 7. Inflight

The staging job deploys each pull request with `--strategy PREVIEW`. `inflight_shards` then commits that pull request's objects to `.opentide/inflight/` on the default branch. A tenant that accepts `PREVIEW` therefore holds the last pull request's version of a rule, which is not the committed object and is not drift.

- **Two expectations on PREVIEW tenants.** For a rule with an inflight shard, drift compiles the rule twice: from the committed object, and from the shard's object. The shard is applied with the overlay rule of [workspace](../specs/workspace.md#inflight-preview-shards): a higher `metadata.version`, or an equal one in a wrapped shard. A held body that matches the committed expectation is `in_sync`. One that matches only the shard's is `inflight`, and the finding names the shard's `change.number`, `change.url` and `written_at`.
- **Matching neither is drift.** The finding is `drifted`, with its differences against the committed expectation, and the shard's differences beside them, so an edit made on top of a preview is visible.
- **New rules from a pull request.** A rule that exists only in a shard is expected on PREVIEW tenants and is reported `inflight` when held. It is not left for unmanaged discovery. On platforms that assign ids, a CI PREVIEW deploy never creates a rule without a binding ([deployment state](../specs/deployment-state.md#deploy-decisions), row 6), so those rules do not occur there.
- **RELEASE tenants never take a shard.** A tenant that accepts only `RELEASE` receives only the default branch. A pull request's version found there is `drifted`.
- **A tenant that accepts both** (`UNIVERSAL`, or a tenant listed under both strategies) is a production tenant for this rule and takes no shard (unresolved question 2).
- **Stale shards.** A shard whose pull request closed without merging stays until `generate inflight prune` removes it, and would hide drift for ever. Drift reports a shard older than `inflight_max_age` (default 14 days, by `written_at`) as `stale_inflight` beside the finding. Its rule is then compared with the committed object alone.

### 8. The command

#### 8.1 Usage

```text
opentide drift [--strategy PREVIEW|RELEASE]… [--platform P]… [--tenant T]…
               [--format text|markdown|json] [--output FILE] [--allow-drift]
```

- `--format markdown` and `--format json` print the report as the whole of stdout, or write it to `--output`.
- `--output` with `--json` keeps the command's envelope on stdout and writes the report to the file. This is the form CI uses.
- `--allow-drift` reports drift but exits 0.

#### 8.2 Exit codes

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every compared rule is `in_sync` or `inflight`. |
| 0 | `skipped` | | Nothing could be compared: every expectation is `unsupported`. |
| 1 | `issues` | `drift_found` | At least one rule is `drifted`, `missing`, `lingering` or `not_deployed`. With `--allow-drift`: exit 0, status `issues`. |
| 1 | `failed` | `drift_incomplete` | No drift, but some rules are `unreadable` or `not_reached`. |
| 2 | `failed` | `usage_*` | A usage error. |

#### 8.3 Output

The `--json` envelope's `data`:

```json
{
  "summary": {"rules": 412, "in_sync": 405, "inflight": 3, "drifted": 1, "missing": 0,
              "lingering": 1, "not_deployed": 0, "unreadable": 0, "not_reached": 2, "unsupported": 0},
  "platforms": [{"platform": "sentinel", "supported": true, "tenants": ["prod", "staging"]}],
  "findings": [{
    "platform": "sentinel", "tenant": "prod",
    "uuid": "7f1c…", "name": "Suspicious LSASS access", "status": "PRODUCTION", "expect": "enabled",
    "remote_id": "7f1c…", "state": "drifted",
    "differences": [{"path": "properties.enabled", "kind": "changed", "expected": true, "observed": false}],
    "inflight": null, "reason": null
  }]
}
```

`findings` lists every rule that is not `in_sync`. The Markdown report has these parts, in order:

- it starts with the line `<!-- opentide-drift -->`, so CI can find the issue it opened before;
- a title, such as "2 rules out of step", "3 rules could not be read" or "tenants in sync";
- a table per tenant counting each state;
- a section per state listing its rules, each with a table of the fields that differ;
- a footer saying that nothing was written to any tenant.

### 9. Safety

#### 9.1 Read-only by construction

The read-back interface has one operation, read one rule by its id. Each implementation calls only its connector's read endpoint (11). A test greps every read-back module for the platform's write calls and fails if one appears.

#### 9.2 Credentials

Drift uses the tenant's `setup` credentials, as deploy does. Tenants MAY set read-only credentials for drift, the same `[tenants.<check>]` override RFC 0023 proposes for backtests (unresolved question 4). The nightly job maps only the credentials of the platforms in its scope.

#### 9.3 Redaction

Reports become issues, which everyone who can read the repository can read. A report:

- MUST NOT print paths the profile marks `secrets`;
- MUST cut values at 240 characters;
- MUST print differences only, never whole bodies;
- SHOULD redact resource ids that embed account identifiers, such as ARM ids with subscription ids;
- SHOULD redact person identifiers, such as Kibana `created_by`, Datadog `creator` and Defender `createdBy`.

Rule names and queries are already in the repository, so the report adds no new exposure.

### 10. CI

#### 10.1 The job

Drift is a property of the tenants, not of a change. The generated job:

1. **Trigger.** Runs on a schedule and by hand, on the default branch only. It MUST NOT run on a push, a pull request or a merge request.
2. **Wait.** Waits for a deploy in progress, so it never reads a tenant halfway through a write. It joins the deploy jobs' serialisation for its scope:
   - GitHub: the deploy's concurrency group, where the generated pipeline has one (unresolved question 5);
   - GitLab: `resource_group: opentide-production`, plus `opentide-staging` in `PREVIEW` scope;
   - Azure: the production stage's exclusive lock.
3. **Check out.** Checks out the default branch's tip. The tip holds the production write-back (bindings and promoted statuses) and the inflight shards.
4. **Prune.** In `PREVIEW` scope, runs `opentide generate inflight prune` in its own workspace first, without committing, so that a shard a merge already superseded never stands in for the committed object.
5. **Compare.** Runs `opentide --json drift --strategy <scope> --format markdown --output opentide-reports/drift.md > opentide-reports/drift.json`.
6. **Report.**
   - Exit 1: opens or updates one issue labelled `opentide-drift`, with the Markdown as its body and a comment per run while drift persists.
   - Exit 0: closes that issue.
   - Exit 2: fails the job and leaves the issue alone.

   The Markdown also goes to the job summary, and both reports are kept as an artifact.

#### 10.2 Options

| Option | `setup ci` flag | Manual run input | Default | Effect |
|--------|-----------------|------------------|---------|--------|
| Tenants | `--drift-strategy` | `strategy` | `RELEASE` | `RELEASE`: production only. `PREVIEW`: staging, with inflight. `all`: both. |
| Platforms | `--drift-platform`, repeatable | `platform` | every enabled platform | Limits the reads and the credentials mapped. |
| Tenant | none | `tenant` | every tenant in scope | One tenant, for a check after an incident. |
| Schedule | `--drift-schedule` | none | `17 3 * * *` UTC | The cron written to the file. GitLab keeps it in the pipeline schedule. |
| Issue | `--drift-issue` / `--no-drift-issue` | none | on | Off: the run only fails and keeps its reports. |

The header's `regenerate with` line records the flags, and a regenerate keeps them, as with `--prune`.

#### 10.3 Per provider

| Provider | File | Trigger | Issue |
|----------|------|---------|-------|
| GitHub | `.github/workflows/opentide-drift.yml` | `schedule` and `workflow_dispatch` with the inputs of 10.2. `permissions: contents: read, issues: write`; `environment: production` | `gh`: one open issue labelled `opentide-drift` |
| Azure | `opentide-drift.yml` | `trigger: none`, `pr: none`, `schedules` on the default branch with `always: true`; runtime parameters for a manual run | none: the run fails and publishes the reports |
| GitLab | a `drift` job in `.gitlab-ci.yml` | a pipeline schedule on the default branch with `OPENTIDE_DRIFT=true`; `OPENTIDE_DRIFT_STRATEGY`, `OPENTIDE_DRIFT_PLATFORM`, `OPENTIDE_DRIFT_TENANT` as schedule variables | the issues API with `OPENTIDE_DRIFT_TOKEN`; without it the job only fails |

**GitLab schedules.** The generated `workflow:rules` admit every pipeline on the default branch, so a schedule there runs the whole pipeline, `deploy_production` included. With `--drift`, every other job starts with a rule that excludes schedules. That rule SHOULD be emitted whether or not drift is on (unresolved question 6).

### 11. Platforms

#### 11.1 Read endpoints

| Platform | Read endpoint | Ownership marker (for 2.0) | Notes for its read-back |
|----------|---------------|----------------------------|-------------------------|
| `sentinel` | ARM `GET …/alertRules/{uuid}` | none: the uuid is the resource name | Durations in seconds; ARM defaults; ordered lists |
| `microsoft_defender` | Graph beta `GET /security/rules/detectionRules/{id}` | `opentide-` id prefix | `status: autoDisabled` is its own drift; tactics as sets |
| `splunk` | `GET saved/searches/<name>` (Atom) | description line `opentide rule <uuid>` | Booleans as `1`/`true`; check `disabled` even when not sent |
| `sentinel_one` | `GET /web/api/v2.1/cloud-detection/rules?ids=` | none | Ids near 1.9e18: never parse as floats |
| `crowdstrike` | `GET /correlation-rules/entities/rules/v1?ids=` | `comment` prefix | |
| `harfanglab` | `SigmaRule/{uuid}/`; YARA by name | none | |
| `carbon_black_cloud` | watchlist, report, IOC | report title | N+1 reads, cached per run; IOC order is not drift |
| `elastic` | `GET /api/detection_engine/rules?rule_id=` | tags | Per space; `revision` and `updated_by` as evidence |
| `sysdig` | rule and policies | none | Disabled means in no enabled policy |
| `bitdefender` | `getCustomRulesList` with `type: 1`, paged | `opentide:<uuid>` tag | `type` defaults to exclusions |
| `graylog` | `GET /api/events/definitions/{id}` | `opentide.<uuid>` tag (7.2+) | Notification aliases need a tenant compile (4.4) |
| `exabeam` | `GET /correlation-rules/v2/rules/{id}` | description line | `autoDisabled`; 100 requests a minute |
| `google_secops` | rule and its `RuleDeployment` | none | Compare the latest revision only, never `revisionId` |
| `datadog` | `GET /api/v2/security_monitoring/rules/{id}` | `opentide_uuid:` tag | Owned keys only; tags as a set |

#### 11.2 Deploy defects that drift exposes

Drift reports these every night, because a redeploy does not repair them. They are opentide issues, not spec changes, listed so the capability matrix does not overclaim:

1. Splunk's unchanged check ignores `disabled`, so a search disabled by hand counts as unchanged.
2. Defender's update never clears `recommendedActions`.
3. CrowdStrike's PATCH drops nulls, so removed tactics and techniques stay.
4. Sentinel and Elastic keep fields the repository no longer sends.
5. HarfangLab YARA rules are created without an id but deleted by uuid.

A platform's `drift` capability becomes `yes` only once its read-back and parity fixtures land and the defects on its row are fixed.

#### 11.3 Plugins

`PlatformPlugin.inspect(remote_id) -> dict | None` is optional. A plugin without it is `unsupported`. A plugin with it supplies its profile as data.

### 12. Plan

| Phase | Delivers | Exit criteria |
|-------|----------|---------------|
| 0 | This RFC accepted; `specs/drift.md`; the capability column. | Maintainers' approval. |
| 1 | The prototype renamed `opentide drift`; Sentinel, Elastic and Datadog read-backs with parity fixtures; JSON and Markdown; the nightly job with the options of 10.2. | Fixtures in this repository; a live run on the maintainers' tenants. |
| 2 | Inflight reconciliation (7); tenant compile for placeholders (4.4); redaction of account and person ids (9.3). | Fixtures with shards, and a stale shard. |
| 3 | Read-backs for the other eleven platforms, one PR each, with the defects of 11.2 fixed first. | Parity fixtures per platform. |
| 4 | Unmanaged rules: list endpoints and ownership markers (drift 2.0). | A spec revision. |

## Drawbacks

- **Two comparisons to keep in step.** Until deploy calls drift's comparison directly, a deploy change must be mirrored in its profile. The parity fixtures catch a mismatch, but only for the classes they cover.
- **Production credentials in a scheduled job.** The nightly job holds the same credentials as the production deploy, on a schedule rather than on a reviewed merge. Read-only credentials (9.2) are the mitigation; not every platform offers them.
- **Load.** One read per rule per tenant per night. On Exabeam (100 requests a minute) or Carbon Black (N+1 reads) a large catalogue takes minutes. List endpoints would be cheaper and come with 2.0.
- **Noise until the defects are fixed.** A platform with a deploy defect (11.2) reports the same drift every night. Its capability stays `no` until the defect is fixed.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| **Raw JSON diff of the request and the response.** | Flags every rule on every platform (4.2). |
| **A per-field mapping table written separately from deploy.** | A second source of truth, which drifts from deploy's own comparison. Reusing the unchanged check makes "in sync" mean exactly "nothing to deploy". |
| **Redeploy everything nightly.** | Overwrites console fixes that may be right, sends every rule, trips `max_changed_rules`, and reports nothing. |
| **Hash the deployed body and store it in deployment state.** | Cheap to compare, but says nothing about which field changed, needs a write on every deploy, and fails on any server-side normalisation. |
| **Run on every push to the default branch.** | Drift happens between pushes, and the production deploy just wrote every changed rule. A schedule finds what pushes cannot. |
| **The vendors' own change logs (ARM activity log, Kibana rule history).** | Few platforms keep one, with different retention. They say who changed a rule, not whether it matches the repository. They may be a good source for the finding's evidence later. |

## Unresolved questions

1. **Tenant compile.** Should 1.0 compile with tenant reads, so Graylog notification aliases and other `<tenant-read:…>` paths compare, at the cost of more reads per tenant?
2. **`UNIVERSAL` and shared tenants.** A tenant that accepts both strategies is treated as production and takes no shard (7). Is that right for teams that deploy pull requests to their only tenant?
3. **Unmanaged rules.** Should 2.0 report every rule on a tenant that carries opentide's ownership marker but is not in the repository? Should it report unmarked rules at all, and which list would that be?
4. **Read-only credentials.** One override shared with RFC 0023 (`[tenants.readonly]`), or one per check?
5. **GitHub serialisation (unverified against the spec).** [deployment-state](../specs/deployment-state.md#continuous-integration) requirement 1 says GitHub's production job MUST NOT be in a `concurrency` group, because GitHub cancelled pending runs. opentide's current pipelines use groups with `queue: max`, which keeps every pending run. The spec and opentide should be reconciled first. Drift then waits on whatever serialises the deploy.
6. **The GitLab schedule fence.** Should `setup ci` always emit the rule that keeps deploy jobs out of scheduled pipelines? Today a schedule on the default branch deploys to production. That is a fix to the deployment spec, separate from drift.
7. **Defender's `autoDisabled` and Exabeam's `autoDisabled`.** Are these drift (`drifted` on `enabled`), or a state of their own (`disabled_by_platform`) whose advice differs?

## References

- [opentidehq/specifications#123](https://github.com/opentidehq/specifications/issues/123), the spec-change issue
- opentidehq/opentide branch `claude/charming-newton-j36p29`: the prototype (`opentide hygiene`), its design note `docs/internal/hygiene.md` and its parity tests
- opentide#1711, the deploys' read-before-write check that defines "unchanged"
- [workspace: inflight preview shards](../specs/workspace.md#inflight-preview-shards); [deployment state](../specs/deployment-state.md); [deployment](../specs/deployment.md#strategy-semantics)
- Microsoft Sentinel: [Alert Rules - Get](https://learn.microsoft.com/en-us/rest/api/securityinsights/alert-rules/get)
- Microsoft Defender: [Get detectionRule (beta)](https://learn.microsoft.com/en-us/graph/api/security-detectionrule-get?view=graph-rest-beta)
- Splunk: [saved/searches/{name}](https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTsearch#saved.2Fsearches.2F.7Bname.7D)
- Elastic: [Retrieve a detection rule](https://www.elastic.co/docs/api/doc/kibana/operation/operation-readrule)
- Datadog: [Get a rule's details](https://docs.datadoghq.com/api/latest/security-monitoring/#get-a-rules-details)
- Graylog: [event definitions API](https://go2docs.graylog.org/current/interacting_with_your_log_data/event_definitions.html)
- Google SecOps: [rules.get](https://cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.rules/get), [getDeployment](https://cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.rules/getDeployment)
- Prior art: Terraform `plan` refresh and drift detection; Argo CD sync status (`Synced`, `OutOfSync`) and its ignore-differences rules, the model for profiles
