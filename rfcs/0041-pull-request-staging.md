# RFC 0041: Pull-request staging on every platform

- **RFC:** 0041
- **Title:** Pull-request staging on every platform: adoption by marker and the inflight id record
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-21
- **Normative text:** [deployment-state](../specs/deployment-state.md) 1.21 ([Adoption](../specs/deployment-state.md#adoption), [Inflight id record](../specs/deployment-state.md#inflight-id-record), CI requirements 9 and 10); [workspace](../specs/workspace.md) 1.18; [deployment](../specs/deployment.md) 1.15; [drift](../specs/drift.md) 1.16; a "Pull-request staging" section in [sentinel-one-1.0](../specs/platforms/sentinel-one-1.0.md#pull-request-staging) 1.6, [crowdstrike-1.0](../specs/platforms/crowdstrike-1.0.md#pull-request-staging) 1.5, [sysdig-1.1](../specs/platforms/sysdig-1.1.md#pull-request-staging) 1.20, [sysdig-falco-1.0](../specs/platforms/sysdig-falco-1.0.md#pull-request-staging) 1.1, [bitdefender-1.0](../specs/platforms/bitdefender-1.0.md#pull-request-staging) 1.7, [graylog-1.0](../specs/platforms/graylog-1.0.md#pull-request-staging) 1.7, [exabeam-1.0](../specs/platforms/exabeam-1.0.md#pull-request-staging) 1.3, [google-secops-1.0](../specs/platforms/google-secops-1.0.md#pull-request-staging) 1.7, [datadog-1.0](../specs/platforms/datadog-1.0.md#pull-request-staging) 1.6, [splunk-macros-1.0](../specs/platforms/splunk-macros-1.0.md#pull-request-staging) 1.1. Where this RFC and a spec differ, the spec wins.
- **Issue:** [opentidehq/specifications#234](https://github.com/opentidehq/specifications/issues/234)
- **Bug:** [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228) (staging deploys refuse to create rules on 8 of 14 platforms), [opentidehq/opentide#4229](https://github.com/opentidehq/opentide/issues/4229) (pull-request staging is a core requirement for every platform)
- **Related:** [RFC 0010](0010-deployment-external-ids.md) (deployment state, which this amends), [RFC 0024](0024-drift-detection.md) (inflight reconciliation), [RFC 0027](0027-datadog-live-tenant-corrections.md) (the Datadog create-confirmed lookup, the precedent for a lookup by marker), [RFC 0039](https://github.com/opentidehq/specifications/pull/224) (environments, draft: its open question 3 closes here)
- **Implementation:** opentidehq/opentide#4230 (the seam), #4231 (the inflight id record), #4232 (Datadog, Exabeam, Graylog, Sysdig, Falco definitions, Splunk macros), #4233 (SentinelOne, CrowdStrike, Bitdefender, Google SecOps), #4229 (docs, skills, and the check that holds the rule)
- **Type:** not a platform RFC. It is cross-cutting, like [RFC 0024](0024-drift-detection.md) and [RFC 0034](0034-deploy-verification.md): it adds no platform and changes each platform's deploy lifecycle through one shared contract, so the platform-rfc checklist does not apply; each platform spec carries its own "Pull-request staging" section.

## Summary

Every platform MUST deploy to a staging tenant from a pull or merge request: create, update, disable, and delete. Today a pull-request run refuses every create on the eight platforms whose vendor assigns the rule id (SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, Datadog), and on Sysdig Falco definitions and Splunk macros, with `deployment_state_unpersisted`, because only the production job commits deployment state. This RFC lifts the refusal with two mechanisms that together make a pull-request create idempotent:

1. **Adoption (find before create).** A rule with no binding on a tenant is looked up on that tenant by its **opentide marker** (the rule's uuid, written by deploy into a tag, a description line, or, where names are unique, the name) before anything is written, in every run. One match is adopted (`<platform>_rule_adopted`), several fail (`<platform>_rule_duplicated`), and a failed lookup fails (`<platform>_rule_lookup_failed`) and never falls through to a create.
2. **The inflight id record.** What a pull-request run created or adopted is written to `.opentide/inflight/deployment/<uuid>.json` (`inflight.deployment::1.0`, the shard format plus the changes holding each binding), published to the default branch by the staging job, read by the next run after the shard, and used by a new `opentide deploy retire-staging` to delete a staging copy no open or merged change holds. **The shard is the state of the tenants production deploys; the record is the state of the tenants only `PREVIEW` reaches.** A binding moves into the shard (the production job's fold) only when a change merged into the default branch held it, on a tenant that accepts `RELEASE`.

`deployment_state_unpersisted` remains only for a platform that does not adopt (a deployer plugin). The change is additive for files: shards are unchanged, and the record is a new file. It changes behaviour: pull-request runs create, and every run may list the tenant once before a create.

## Motivation

### The bug

[RFC 0010](0010-deployment-external-ids.md) moved vendor ids into committed shards and found, in opentide#554, that every staging rerun created another untracked remote rule. Its fix was row 6 of the deploy decisions: a create in a run that cannot persist state is refused. That stopped the duplicates and removed staging for half the platforms:

| Platform | Pull-request create today | Why |
|----------|---------------------------|-----|
| Sentinel, Microsoft Defender, Splunk, HarfangLab, Carbon Black Cloud, Elastic | Created | The id is derived from `metadata.uuid` (or the saved-search name); a rerun updates the same rule |
| SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, Datadog | **Refused**, `deployment_state_unpersisted`, exit 1 | The vendor assigns the id; only the production job commits it |
| Sysdig Falco definitions, Splunk macros | **Refused** | Their state files are committed only by the production job |

A new rule for those platforms therefore reaches its first tenant when the production job runs after merge. Nothing is previewed, and the opentide documentation turned the gap into advice ("give such platforms no tenant accepting `PREVIEW`, or accept that the staging job fails for new rules"). [RFC 0039](https://github.com/opentidehq/specifications/pull/224) carried the refusal forward as its open question 3. That is the defect this RFC fixes.

### Why both mechanisms

Adoption alone is not enough:

- A vendor's listing may not show a rule for a while after its create (search indexes are eventually consistent). A rerun a minute later could miss the copy and create a second.
- A rule renamed between runs is listed under its new name only on a platform that lists by name (Sysdig), so its earlier copy is not seen.
- Without a record, nothing knows which staging copy a closed, unmerged pull request left behind, so nothing can remove it.

The inflight id record alone is not enough either:

- A run that cannot publish it (a fork, a job without write access, a push that lost its race) would duplicate on rerun.
- A lost write-back loses it, as a lost shard did.
- A production run on a tenant that also takes `PREVIEW` would create a second copy of what a pull request made.

Together, the record covers the window and the rename, the marker covers a lost record, and the lookup also repairs a lost shard in production.

### Who is affected

- Detection engineers on the eight platforms, who get staging previews of new rules for the first time.
- Operators: the staging job now needs write access to the repository (as `inflight_shards` already has), and a `staging_cleanup` job is generated.
- Implementers: a lookup per platform, the record, fold, and retire-staging (opentidehq/opentide#4230–#4233).

## Research

Sources, as read on 2026-12-21:

| Label | Source |
|-------|--------|
| [spec] | The platform specs in this repository at `main` 289e3b0 |
| [code] | opentidehq/opentide at `main` (shallow clone of 2026-12-21): `crates/opentide-schema/src/platforms.rs`, `crates/opentide-compile/src/state_plan.rs`, `crates/opentide-connectors/src/*.rs`, `crates/opentide-compile/src/generate/inflight.rs`, `crates/opentide-compile/tests/ci/*.yml` |
| [s1-ai-siem] | SentinelOne ai-siem `Custom_Detection_Rule.md` on GitHub (the console documentation was not reachable) |
| [gofalcon] | CrowdStrike gofalcon and the Falcon Terraform provider on GitHub (the Falcon API documentation was not reachable) |
| [rfc0017-V18] | The live Graylog 7.2 finding V18 of RFC 0017 (`query=tags:…` filters event definitions) |
| [rfc0027] | The Datadog create-confirmed lookup, tested live under RFC 0027 |

Network access was limited to GitHub and package registries. Vendor documentation sites for SentinelOne, CrowdStrike, Bitdefender, Exabeam, Google SecOps and Datadog could not be reached; every "not verified" item below is one, and each platform spec lists its own.

### Where the refusal lives

- [code] `Settings::unpersisted` in `state_plan.rs` returns `deployment_state_unpersisted` for any create in CI unless the run includes `RELEASE` on a push, or `--persist-state-externally` is given (generated pipelines never pass it). The connectors carry the same code into the deploy outcome (`connector.rs`), and the Falco definitions and Splunk macros senders refuse before preflight (`deploy_send/definitions.rs`, `deploy_send/splunk_macros.rs`).
- [code] The registry (`platforms.rs`) marks the eight platforms with an `ExternalId` other than `None`; that is the set row 6 applies to.

### How the inflight shards are published

- [code] The generated `inflight_shards` job runs on pull requests with `contents: write`, checks out `.opentide/inflight` from the default branch's tip, runs `opentide generate inflight`, commits `.opentide/inflight/` in a worktree at that base with `[skip ci]`, and pushes to the default branch, rebasing and retrying up to five times. The staging deploy job (`deploy_staging`, `environment: staging`) is a separate job with the tenant secrets and no write access.
- [code] `inflight::load` and `inflight::superseded` read only the `*.json` files directly under `.opentide/inflight/` (`read_dir`, no recursion). A subdirectory is invisible to shard readers and to `generate inflight prune`. That is why the record lives at `.opentide/inflight/deployment/`.
- [code] `generate inflight prune` removes a shard only when the committed object's version caught up with it; a shard of a closed, unmerged pull request stays until drift calls it stale (`inflight_max_age`, 14 days). Nothing today learns that a pull request closed.

### Markers that exist, and the ones chosen

| Platform | Marker deploy writes | Server-side filter | Listing, cost per tenant per run | Source | New in the body? |
|----------|----------------------|--------------------|----------------------------------|--------|------------------|
| `datadog` | Tag `opentide_uuid:<uuid>` | None | `GET /api/v2/security_monitoring/rules`, 100 per page, every page, cap 1000 pages: `ceil(rules/100)` | [spec], [rfc0027] | No |
| `exabeam` | Description line `opentide: <uuid>` | None (`nameContains` only) | `GET /correlation-rules/v2/rules`, one unpaged answer: 1 | [spec], [code] | No |
| `graylog` | 7.2 and later: tag `opentide.<uuid>`; 6.3 to 7.1: description paragraph `opentide: <uuid>` | None (the 7.2 filter would hide a pre-upgrade description marker) | `GET /api/events/definitions/paginated`, 100 per page, cap 50 pages: 1 for up to 100 tagged definitions on 7.2 | [spec], [rfc0017-V18] | 6.3 to 7.1 only |
| `sysdig` | Tag `opentide_uuid:<uuid>`, last of the rule's tags; a tuning carries none and is never adopted | `name=` (how Sysdig lists; the tag decides) | `GET /api/secure/rules/groups?name=<name>`, the call the name check already makes: 1 per rule with no binding, cached by name | [spec], [code] | **Yes** (`tags`) |
| `bitdefender` | Tag `opentide:<uuid>` | None | `getCustomRulesList` (`type: 1`), 100 per page, cap 500 pages: `pagesCount` | [spec], [code] | No |
| `sentinel_one` | Description line `opentide: <uuid>` | None sent; `description__contains=opentide:` MAY be added once verified | `GET /web/api/v2.1/cloud-detection/rules`, 100 per page, cursor, cap 100 pages: `ceil(rules/100)` | [s1-ai-siem], [code] | **Yes** (`description`) |
| `crowdstrike` | Description line `opentide: <uuid>` | None used | `GET /correlation-rules/queries/rules/v1` (ids, 100 per page by offset, cap 100 pages), then `GET /correlation-rules/entities/rules/v1?ids=` per page, the two calls the connector already makes: `2 × ceil(rules/100)` | [gofalcon], [code] | **Yes** (`description`) |
| `google_secops` | `meta` entry `opentide_uuid = "<uuid>"` in the rule text | None documented | `GET <instance>/rules?view=FULL`, 1000 per page, page token, cap 1000 pages: `ceil(rules/1000)` | [spec], [code] | No |
| Falco definitions | (kind, name, append) | `name=` | `GET /api/secure/falco/{macros,lists}/groups?name=<name>`, cached per (kind, name) | [spec] | No |
| Splunk macros | (app, name, arity) | the stanza path | `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>` (preflight) | [spec] | No |

Choices:

- **SentinelOne.** A STAR rule has no tag member, and [s1-ai-siem] documents the listing's `tags` filter as ignored. The description line is the contract's second preference. `description__contains` is documented, but whether it matches a substring or tokenises is not verified, so the listing reads every rule of the scope and the filter is an optimisation the connector may send once a console confirms it. The name was never a candidate.
- **CrowdStrike.** The correlation rule body has no tag member ([gofalcon], [code]); `name` is not unique; `comment` is rewritten on every update. The description line is the only stable field. The FQL `filter` and `q` exist, but nothing says which members they match, and a narrowing that hid a rule would cause a duplicate, so the listing reads every rule. It uses the ids query and the entities read the connector already makes, rather than the combined endpoint, whose paging is not recorded.
- **Bitdefender.** Deploy already writes the `opentide:<uuid>` tag "for analysts and audits" ([RFC 0016](0016-bitdefender-gravityzone-platform.md)). It is kept in that form rather than introducing a second tag.
- **Google SecOps.** `rules.create` takes only the text; deploy already writes `opentide_uuid` into the rule's `meta:` section. FULL view is read because BASIC was not confirmed to carry the meta map; a missed read would duplicate.
- **Graylog.** Contrary to the issue's note, the connector does not look rules up today: `graylog_create_unconfirmed` only tells the operator to find the definition. 7.2 sends a tag already; 6.3 to 7.1 have no tags, so a description paragraph is added there.
- **Sysdig.** A rule carries `tags`, so the marker is the tag `opentide_uuid:<uuid>`, added last to the tags deploy derives; the create and update goldens gain it. Sysdig lists rules by name, so the name is how the rule is found, and the tag is what adopts it: a hand-made rule of the same name has no tag and stays `sysdig_rule_name_taken`. A tuning (an append to a rule) is sent with `tags: []`, Falco does not append tags, and whether Sysdig keeps a tag on an append is not verified, so a tuning carries no marker and is never adopted: an unbound custom tuning of its name is `sysdig_rule_name_taken`. A Sysdig-managed rule is never adopted.

## Detailed design

### 1. Affected specs

| Path | Version | Change |
|------|---------|--------|
| `specs/deployment-state.md` | 1.20 → 1.21 | The staging rule; [Adoption](../specs/deployment-state.md#adoption); deploy decisions rows 3b, 4, 4a, 6, 7, 7b; "The run cannot persist state" and "Where a binding is recorded"; the [inflight id record](../specs/deployment-state.md#inflight-id-record), fold and retire-staging; name-keyed state; CI requirements 2, 4, 5 extended and 9, 10 added; codes; defaults |
| `specs/workspace.md` | 1.17 → 1.18 | Inflight id records beside the shards; `deploy_staging` publishes them; `staging_cleanup` |
| `specs/deployment.md` | 1.14 → 1.15 | Creates look up by marker first; pull-request runs create on every platform |
| `specs/drift.md` | 1.15 → 1.16 | Drift reads record bindings on `PREVIEW`-only tenants; `ci_cannot_create` only for a platform that does not adopt |
| `specs/platforms/*` (ten files above) | minor bump each | A "Pull-request staging" section: marker, listing, outcomes and codes, record, retire call, what was not verified |
| `schemas/inflight.deployment.1.0.schema.json` | new | Checker artefact for the record |
| `fixtures/inflight/deployment/` | new | Two valid records (every platform the record takes; a merged change with a `displaced` entry) and sixteen invalid ones |
| `fixtures/platforms/graylog/*.create.api.json`, `fixtures/drift/sentinel_one/` | changed | The new marker in the Graylog 6.3 to 7.1 create bodies and in SentinelOne descriptions |
| `vocabularies/` | none | |

No object schema changes. `deployment.state::1.0` is unchanged.

### 2. The rule

> Every platform MUST deploy to a staging tenant from a pull or merge request: create, update, disable, and delete, as the production job does. A platform that can reach a tenant only after merge does not meet this spec, and no generated job or document may tell users to give a platform no staging tenant.

A platform whose vendor assigns the id says, in a "Pull-request staging" section of its spec, how a pull-request run finds a rule it created earlier without the shard (marker and listing call), records the id in the inflight id record, and removes its staging copy when the pull request closes unmerged. [RFC-level enforcement of that section for new platform RFCs](#10-new-platforms) is part of #4229.

### 3. Adoption

A platform **adopts** when its spec has a "Pull-request staging" section and the registry says so. On such a platform, a rule with no binding on a tenant is looked up by its marker before anything is written, in every run, and on every path that writes:

| Lookup | Result | Code | Level |
|--------|--------|------|-------|
| None | Create; for `DELETION` and `DISABLEMENT`, nothing | — / `external_id_missing` | — / warning |
| One | Adopt: update it to the block, or disable or delete it; record its id as a create's | `<platform>_rule_adopted` | log record at `WARNING`, like `external_id_recorded` |
| Several | Fail the rule naming every id; write nothing | `<platform>_rule_duplicated` | error |
| Lookup failed | Fail the rule; write nothing; never a create | `<platform>_rule_lookup_failed` | error |

Rules:

- **One exact match rule.** The marker field (a whole trimmed tag, the last non-empty description line trimmed, a rule-text field's value) equals the expected value, in the case deploy writes, compared by the client. A candidate already bound to another rule uuid in a shard or record is excluded. A vendor default or Sysdig-managed rule is never adopted.
- **Server-side filters are an optimisation.** A listing is correct without one; a filter is named only once verified against a tenant or a recording, and the client-side match decides. An unverified filter (SentinelOne's `description__contains`, CrowdStrike's FQL) is not sent. Graylog's `query=tags:opentide`, verified on 7.2.2 (RFC 0017 V18), is dropped too: on 7.2 a definition made before the upgrade carries only the description marker, which the filter would hide.
- **Listings end on the API's end marker** (a null cursor or token, the page count, a reported total), not on a short page; a shortfall against a total fails the lookup.
- **Page caps fail the lookup.** A listing that reaches its page cap with more to read is `<platform>_rule_lookup_failed`, never "none found": a partial listing would create a duplicate of every rule it missed.
- **Order of preference** for a new marker: a tag, then a description line (or a rule-text field such as a YARA-L `meta` entry). The name is never a marker; a platform may list by name and adopt by marker.
- **One listing per tenant per run**, lazy and cached, is the target; a platform that can only filter per rule (Sysdig, by name) says so. A listing taken to settle an unconfirmed create is taken after the create was sent and replaces the cache.
- **Every run.** Adoption is not specific to pull requests. A production run whose shard was lost adopts the rule instead of creating a second one; that is why `<platform>_rule_adopted` is a warning-level log line.
- **"MUST NOT rediscover"** in RFC 0010 is replaced: deploy finds a rule only by its marker, never by title, substring, or similarity.
- **A recorded rule gone from the tenant** in a pull-request run (row 3b) is looked up and created or adopted, instead of the platform's recreate refusal.
- **Dry run.** No vendor call; the plan shows `adopt` for a rule with no binding on an adopting platform, and the outcome reports `created` or `adopted`.

### 4. Deploy decisions

Rows of [deployment-state](../specs/deployment-state.md#deploy-decisions), with the changes in bold:

| # | Situation | Result |
|---|-----------|--------|
| 1 | Legacy key | `external_id_in_rule` |
| 2 | Unreadable shard **or record** | That file's code |
| 3 | Binding present (**the shard's, else, in a run that cannot persist state, the record's**) | Update, disable, delete |
| **3b** | **Binding present, remote rule gone, adopting platform, any run** | **Look up, then 4 or 7; the stale id is replaced in the file the run writes** |
| **3c** | **A shard binding, `DELETION` or a replacement, run cannot persist state** | **`deployment_state_shard_kept` (warning): nothing deleted; a replacement creates the new rule in the record and leaves the shard's** |
| **4** | **No binding, `DELETION`/`DISABLEMENT`, adopting platform** | **Look up: one, disable or delete it; none, `external_id_missing`** |
| 4a | No binding, `DELETION`/`DISABLEMENT`, platform does not adopt | `external_id_missing` |
| 5 | No binding, create, state ignored | `deployment_state_ignored` |
| 6 | No binding, create, run cannot persist state, **platform does not adopt** | `deployment_state_unpersisted` |
| **7** | **No binding, create, adopting platform** | **Look up, then create or adopt; record** |
| 7a | Binding write fails after a create | `deployment_state_write_failed` |
| 7b | No binding, create, platform does not adopt, otherwise | Create, record |

**A pull-request run never deletes, unbinds, or replaces a shard binding of a tenant that accepts `RELEASE`** (row 3c). On a `PREVIEW`-only tenant it acts through the binding it read, normally the record's. It cannot publish the shard, so a delete would leave production's shard pointing at a dead id, and a Sysdig rename on a tenant that accepts both strategies would delete the production rule. Only a run that persists state, or the fold's `duplicates`, retires a shard's id.

Where a binding is recorded: a run that can persist state (local, `RELEASE` on a push, `--persist-state-externally`) writes the shard; a pull or merge request run writes the record; any other CI run (a push without `RELEASE`) only logs `external_id_recorded`, and its next run adopts.

### 5. The inflight id record

Path `.opentide/inflight/deployment/<uuid>.json`, schema id `inflight.deployment::1.0`, JSON Schema [schemas/inflight.deployment.1.0.schema.json](../schemas/inflight.deployment.1.0.schema.json). The valid fixture, [fixtures/inflight/deployment/valid/00000000-0000-4000-8003-000000000041.json](../fixtures/inflight/deployment/valid/00000000-0000-4000-8003-000000000041.json), abridged to one platform:

```json
{
  "changes": {
    "sentinel_one": {
      "s1-staging": [
        {
          "number": 41,
          "platform": "github",
          "recorded_at": "2026-12-21T10:15:00+00:00",
          "url": "https://github.com/example/detections/pull/41",
          "version": 2
        },
        {
          "number": 57,
          "platform": "github",
          "recorded_at": "2026-12-21T11:02:00+00:00",
          "url": "https://github.com/example/detections/pull/57",
          "version": 3
        }
      ]
    }
  },
  "object_uuid": "00000000-0000-4000-8003-000000000041",
  "platforms": {
    "sentinel_one": {
      "s1-staging": "4241"
    }
  },
  "schema": "inflight.deployment::1.0"
}
```

Decisions and their reasons:

- **The organising rule.** The shard is the state of the tenants production deploys; the record is the state of the tenants only `PREVIEW` reaches, and of pull-request copies on tenants that accept `RELEASE` until their change merges. A binding moves into the shard only when a change merged into the default branch held it, on a tenant that accepts `RELEASE`. Every rule below follows from it: production never reads an unmerged binding, and a `PREVIEW`-only tenant's bindings, which production never deploys, are never put where nothing could delete them.
- **The shard's format, plus `changes`.** `platforms` holds exactly the shard's binding shapes and patterns (a Sysdig binding is the object), so an implementation reuses the shard parser and writer. `changes` (same platform and tenant keys) names the pull or merge requests that hold each binding. Two open pull requests that deploy one rule to one staging tenant share one remote rule; the copy is deleted only when the last of them closes unmerged.
- **One file per rule**, as the shard, so concurrent pull requests touching different rules never conflict, and the production job's fold is per file.
- **Under `.opentide/inflight/`, in a subdirectory.** It is pull-request state like the shards and is published by the same kind of job; shard readers read only the top level ([Research](#how-the-inflight-shards-are-published)), and `generate inflight prune` never removes it. A sibling of `.opentide/states/` was rejected: `.opentide/states/` is what only the production job commits.
- **The six derived-id platforms are recorded too**, by the address deploy derives (Sentinel analytics rule id, Defender detection-rule id, Splunk saved-search name, HarfangLab rule id, Carbon Black Cloud IOC id, Elastic `rule_id`), on a `PREVIEW`-only tenant always, and on a tenant that accepts `RELEASE` only for an address production does not deploy there (a new rule, or a renamed address, until merged). They need no lookup, but a closed pull request's new rule must still be removed from staging.
- **The `merged` flag; fold only merged changes.** The fold marks a change `"merged": true` when the forge reports it merged into the default branch; `version` (the rule's `metadata.version` the change last deployed) is the fallback when the forge cannot be asked, read from the default-branch tip, as `generate inflight prune` does for shards, and works for merge, squash, and rebase merges alike, where comparing commits would not. A version alone never marks a change the forge reports open, and a change merged into another base (stacked) is closed. Only a binding a merged change held, on a tenant that accepts `RELEASE`, moves into the shard; an unmerged binding is never folded over production's. Fold runs over every record, not only the push's diff.
- **No fold for `PREVIEW`-only tenants.** Production never deploys them, so a binding folded into the shard there could never be updated or deleted by any run. It stays in the record as that tenant's state, with its merged flag, after its pull requests close; a later pull request reads and refreshes it, and retire's sweep removes it once the default branch no longer holds the rule.
- **Retire deletes whatever no change holds, never what production deploys.** A binding whose list empties (no open, no merged change) is deleted on the tenant whether or not the default branch holds the rule, after an ownership check (no shard and no other record's binding, `displaced` or `duplicates` entry binds the id; the remote rule carries this rule's marker). On a tenant that accepts `RELEASE`, it never deletes what the fetched default-branch tip would deploy there (a rule that targets that platform and tenant, the same derived address, or a name-keyed key the tip's file holds): it removes the binding and leaves the rule. A failed check leaves the rule and is logged `staging_retired` as left, never `staging_retire_failed`, so a sweep does not fail forever. Stated limitation: unmerged content left on a both-strategies tenant stays until that rule's next production deploy overwrites it, as today. Change lists are therefore never empty. Retire never folds: `staging_cleanup` commits only `.opentide/inflight/`.
- **`displaced` and `duplicates`.** When the fold finds a different id in the shard for a binding a merged change held, the merged deployment wins and the shard's former binding moves to the record's root `displaced`, which `staging_cleanup` deletes without the marker requirement: the shard proved ownership, and a rule deployed before the marker carries none. `duplicates` holds ids the record replay found in conflict, and ids the no-forge fold would not let displace; they get the full check. Every lookup excludes both, so a displaced rule is never adopted back. Without them, the displaced id would never be retired and every later lookup would be `<platform>_rule_duplicated`.
- **No displacement without the forge.** A change marked merged only by the version fallback may fill an empty shard slot or confirm the same id, but never displaces a shard binding: its id goes to `duplicates`. A version is evidence the rule merged, not that this pull request's copy is production's.

Lifecycle:

| Event | Who | What happens to the record |
|-------|-----|----------------------------|
| Pull-request run creates, adopts, or uses a record binding | `opentide deploy` in `deploy_staging` | The change is added to the binding's list (or its `version` and `recorded_at` refreshed); a delete removes the binding |
| After the staging deploy, whenever it started | `deploy_staging` (CI requirement 9) | Committed with `[skip ci]` and pushed to the default branch, as `inflight_shards` pushes shards: rebase and retry, replay per binding on conflict |
| Rerun of the pull request | `opentide deploy` | Read after the shard (the shard wins) |
| Merge | The production job (CI requirement 2) | **Fold**, over every record: merged changes get `merged: true`; on a tenant that accepts `RELEASE`, a binding a merged change held moves into the shard (same id: dropped; a different id: the record's wins, the shard's goes to `duplicates`); on a `PREVIEW`-only tenant the binding stays, keeping the newest merged change and any open ones |
| Close without merging (or merged into another base) | `staging_cleanup` (CI requirement 10) | **Retire**: the change leaves every list; a binding no open or merged change holds is deleted on the tenant after the ownership check, whether or not the default branch holds the rule; every `duplicates` entry is deleted; kept until the delete succeeds |
| Schedule | `staging_cleanup` | **Sweep** of every record: the same retire for every binding no change holds and every duplicate, and, on a `PREVIEW`-only tenant, for a binding whose rule the default branch tip no longer holds and no open change lists |

### 6. Closing without merging: `opentide deploy retire-staging`

A new subcommand, run by a new generated job with the staging environment's credentials:

- **GitHub Actions:** `on: pull_request: types: [closed]` with `if: github.event.pull_request.merged == false` runs `opentide deploy retire-staging --change ${{ github.event.pull_request.number }}`; a scheduled run is the backstop. The workflow's other jobs gain `github.event.action != 'closed'`.
- **GitLab CI and Azure Pipelines** have no merge-request-closed pipeline event; a scheduled run asks the forge which recorded changes closed unmerged (a token that can read merge requests or pull requests). Where it cannot ask, a change whose newest `recorded_at` is older than `inflight_max_age` and whose rule the default-branch tip does not hold at its `version` is treated as closed; a still-open change recreates its copy on its next run.

Each platform's delete call is in its spec (SentinelOne `DELETE /web/api/v2.1/cloud-detection/rules` with an id filter; CrowdStrike `DELETE /correlation-rules/entities/rules/v1?ids=`; Bitdefender `deleteCustomRule`; Google SecOps `DELETE rules/<id>`; Datadog and Exabeam `DELETE …/rules/<id>`; Graylog `DELETE /api/events/definitions/<id>`; Sysdig leaves the policies, then deletes). A not-found answer counts as deleted. Before each delete, retire checks ownership: no shard and no other record's binding, `displaced` or `duplicates` entry binds the id, and the remote rule read by id carries this rule's marker (skipped for a `displaced` id). On a tenant that accepts `RELEASE` it never deletes what the default-branch tip deploys there. A failed check leaves the rule and removes the binding (`staging_retired`, left). A failure is `staging_retire_failed` (error) and keeps the binding; each success is logged `staging_retired`. The six derived-address platforms say in their own "Pull-request staging" sections what retire deletes, and check that the object is opentide's before deleting it (a Splunk saved search of the recorded name that opentide did not write is never deleted).

### 7. Name-keyed state

Sysdig Falco definitions and Splunk macros are keyed by name, and their state files are how deploy knows which entries it **owns**: deploy never writes or deletes an entry it did not create or a person did not adopt. Adopting any entry of the key would break that on a staging tenant (a hand-made macro of the same name would be taken over, and later deleted by retire-staging). So:

- a pull-request run binds only to an entry its tenant's state file or its inflight record (`.opentide/inflight/sysdig-falco/<tenant>.json`, `.opentide/inflight/splunk-macros/<tenant>.json`, the state file format with `changes` per entry) already names; that is `sysdig_falco_entry_adopted` / `splunk_macro_adopted`;
- an unrecorded entry of the key is refused as today (`sysdig_falco_name_taken`, `splunk_macro_name_taken`), and an append identical to an unrecorded one is `sysdig_falco_entry_duplicated`;
- a failed read is `sysdig_falco_entry_lookup_failed` / `splunk_macro_lookup_failed`;
- on a tenant that accepts `RELEASE`, production reads the name-keyed records for ownership only: an entry a record names for an open or merged change is not `*_name_taken`; production updates it and writes it into its state file, so the fold later drops the record's copy as the same id; retire never deletes a key the tip's file holds for that tenant;
- a change item has no `version`, so without the forge it counts as not merged and never folds or displaces;
- entries carry the merged flag, are folded only on tenants that accept `RELEASE`, and an entry no open or merged change holds, an unmerged Sysdig append included, is retired by `staging_cleanup`.

The record is therefore needed for both: for ownership on reruns, and for cleanup. Its cost, a stated limitation: a rerun whose record was never published (a GitLab or Azure fork pipeline given staging credentials, a refused publish; GitHub skips fork pull requests) finds its own entry, unrecorded, and fails `*_name_taken` on it. The message names the key and the tenant and tells the user to rerun from a branch of the repository, or to delete the entry on the staging tenant and rerun. A Sysdig tuning, which carries no marker, is affected the same way.

### 8. Continuous integration

| Requirement | Change |
|-------------|--------|
| 2 (overlay) | The production job also overlays `.opentide/inflight/deployment/` and folds it before its dry run and deploy |
| 4, 5 (stage, replay) | The fold is staged and replayed with the shards |
| **9** (new) | `deploy_staging` overlays the shards and records from the tip, deploys, and whenever the deploy started commits only `.opentide/inflight/deployment/`, `.opentide/inflight/sysdig-falco/`, `.opentide/inflight/splunk-macros/` with `[skip ci]` and pushes as `inflight_shards` does; GitHub `contents: write`. A run that cannot push still deploys, adopting by marker. It never commits `.opentide/states/` |
| **10** (new) | `staging_cleanup` runs `opentide deploy retire-staging` and publishes as in 9; it never folds. GitHub: on `closed` for same-repository changes, and a schedule that sweeps every record (it also catches stacked pull requests merged into another base, which fire no `closed` event). It holds the staging lock, and GitLab's `opentide-deploy` group where a tenant accepts both strategies |
| Forks | GitHub skips `deploy_staging` for fork pull requests (no secrets there); `pull_request_target` is forbidden; `pull-requests: read` for the forge queries; a refused publish is `staging_record_unpublished` |
| Git policy | `.opentide/inflight/` MUST be committed; an ignored one is `inflight_record_ignored` |

`.opentide/states/` stays the production job's alone.

### 8a. Concurrency

Four generated jobs write under `.opentide/`: `deploy_staging` (records), `inflight_shards` (inflight shards), the production write-back (shards, and the fold of the records), and `staging_cleanup` (records). The rules, normative in [deployment-state](../specs/deployment-state.md#concurrency):

- Two pull requests on one rule and staging tenant share one id: a run uses the record's binding whichever change made it and adds its change to the list.
- A rejected push is rebased; a conflict on a record is replayed per binding and per change, change lists merged as a union. Two different ids for one platform and tenant are the only true conflict: this run's id is kept, the other goes to `duplicates`, and `deployment_state_conflict` is reported.
- A fold that removed a binding while a staging run added a change to it keeps the binding in the record with the new change; it is not a production conflict.
- `deploy_staging` and `staging_cleanup` hold one single queued lock (GitHub `opentide-deploy-staging`, GitLab `resource_group`, `opentide-deploy` where a tenant accepts both strategies, Azure the environment lock). `inflight_shards` writes other paths. The production write-back and `staging_cleanup` both touch records, and replay per binding.

### 8b. Security

`deploy_staging` runs pull-request code in a job whose token can push to the default branch. That is the posture `inflight_shards` already has; this RFC widens the paths, not the trust:

- **Same-repository changes only.** On GitHub a fork's pull request gets no secrets, and the generated job is skipped for it; `pull_request_target`, which would run fork code with a write token and secrets, is forbidden. GitLab and Azure fork pipelines run in the fork's context without the staging credentials.
- **What it may commit.** Only `.opentide/inflight/deployment/`, `.opentide/inflight/sysdig-falco/`, `.opentide/inflight/splunk-macros/`, never `.opentide/states/` or a rule file. A person who can open a same-repository pull request can already push branches; what they gain is writing a record, whose effect is bounded: production reads a record binding only through the fold, after merge, and `staging_cleanup` deletes only on staging credentials.
- **A refused publish is loud.** Branch protection that refuses the bot's `[skip ci]` commit fails the job with `staging_record_unpublished` and its remedy.

### 8c. Worked example

A rule `00000000-0000-4000-8003-000000000041`, new in pull request 41, deployed to SentinelOne tenant `s1-staging` (illustrative ids).

**Open, rerun, merge.**

| Step | What runs | Tenant | Record `.opentide/inflight/deployment/…041.json` | Shard |
|------|-----------|--------|------------------------------------------------|-------|
| 1. PR 41 opens | `deploy_staging`: no binding; lookup finds none; create | rule `4241`, description ends `opentide: 00000000-…041` | `platforms.sentinel_one.s1-staging = "4241"`; `changes…= [#41, version 1]`; published | none |
| 2. PR 41 rerun, version 2 | reads the record binding; `PUT 4241` | `4241` updated | `#41` refreshed to version 2 | none |
| 3. PR 41 merges | production run folds: #41 gets `merged: true`. `s1-staging` accepts only `PREVIEW`, so the binding is not folded: it is that tenant's state | unchanged (production does not deploy a `PREVIEW`-only tenant) | `"4241"`, `[#41 merged]` | none |
| 4. PR 57 changes the rule | reads the record binding; `PUT 4241` | `4241` at PR 57's version | `[#41 merged, #57]` | none |
| 5. PR 57 closes unmerged | `staging_cleanup`: #57 leaves the list; #41 (merged) still holds it | unchanged | `[#41 merged]` | none |

Had `s1-staging` accepted both strategies, step 3 would fold: the production run's dry run and deploy read the shard after the fold, so `4241` moves into the shard and the record file is deleted. Had PR 41 been closed unmerged on such a tenant instead, `4241` would never reach the shard: retire deletes it, after checking that no shard binds it, that it carries the marker, and that the default-branch tip does not deploy the rule there. Had the rule reached the default branch some other way (another pull request, a direct push), retire would leave `4241` and only remove the binding: production owns that rule there.

**Open, close.**

| Step | What runs | Tenant | Record |
|------|-----------|--------|--------|
| 1. PR 41 opens | create | `4241` | `"4241"`, `[#41]` |
| 2. PR 57 also deploys the rule | reads the record binding; `PUT 4241` | `4241` at PR 57's version | `[#41, #57]` |
| 3. PR 41 closes unmerged | `staging_cleanup` | unchanged | `[#57]`: the binding is still held |
| 4. PR 57 closes unmerged | `staging_cleanup`: list empty (no open or merged change); ownership check (no shard binds `4241`, its description ends with the marker); `DELETE` with an `ids` filter | `4241` gone | binding removed; file deleted; `staging_retired` |

A lost record (a refused publish) changes step 2 of the first table into a listing that adopts `4241` by its marker, `sentinel_one_rule_adopted`.

### 9. Diagnostics

| Code | Level | Where |
|------|-------|-------|
| `<platform>_rule_adopted` | log record at `WARNING`; no warning exit | deploy |
| `<platform>_rule_duplicated` | error | deploy |
| `<platform>_rule_lookup_failed` | error | deploy |
| `sysdig_falco_entry_adopted`, `_duplicated`, `_lookup_failed`; `splunk_macro_adopted`, `_lookup_failed` | as above | deploy |
| `staging_retired` | log record | retire-staging |
| `staging_retire_failed` | error | retire-staging |
| `deployment_state_shard_kept` | warning | deploy (row 3c) |
| `staging_record_unpublished` | error | staging job, `staging_cleanup` |
| `inflight_record_ignored` | error | staging job, `staging_cleanup` |
| `deployment_state_unpersisted` | error, now only on a platform that does not adopt | deploy |
| `deployment_state_shape`, `_uuid_mismatch`, `_platform` | error, also for the record | validate, deploy |

`<platform>` is the registry identifier, so the concrete codes are `sentinel_one_rule_adopted`, `crowdstrike_rule_duplicated`, `google_secops_rule_lookup_failed`, and so on. Platform-specific codes that keep their meaning: `datadog_create_confirmed` / `datadog_create_unconfirmed` (the unconfirmed-create path, which shares the listing but takes it after the create), `graylog_create_unconfirmed`, `google_secops_create_unconfirmed`, `sysdig_create_unconfirmed`, `bitdefender_create_unconfirmed` and `bitdefender_name_conflict` (now settled by the marker when one marked rule holds the name): the next run adopts the rule an unconfirmed create left.

### 10. New platforms

Part of #4229, landed with this change or right after it: the [platform-rfc skill](../.agents/skills/platform-rfc/SKILL.md) and `AGENTS.md` require a "Pull-request staging" section in a platform RFC, and `scripts/test_rfc_platform_checklist.py` fails one that lacks it.

### 11. Fixtures and tests

| Fixture | Proves |
|---------|--------|
| `fixtures/inflight/deployment/valid/00000000-0000-4000-8003-000000000041.json` | A record binding every platform the record takes, two changes on one binding, in writer form |
| `fixtures/inflight/deployment/valid/00000000-0000-4000-8003-000000000042.json` | A binding held by a merged change (`merged: true`) and a `displaced` entry |
| `fixtures/inflight/deployment/invalid/*.json` (12) | Wrong schema, filename mismatch, unknown platform, a binding breaking its pattern, a binding with no change and the reverse, repeated and unsorted change lists, a bad change platform, a blank derived address, an empty or unsorted `duplicates` list |
| `fixtures/inflight/sysdig-falco/`, `fixtures/inflight/splunk-macros/` | The name-keyed records (`sysdig.falco.inflight::1.0`, `splunk.macros.inflight::1.0`) |
| `fixtures/platforms/graylog/*-6.3*.create.api.json`, `*-7.0*`, `*-7.1*` | The Graylog description marker on versions without tags |
| `fixtures/platforms/graylog/*-7.2*.api.json` | The Graylog marker tag first, so the 64-tag cut never drops it |
| `fixtures/drift/sentinel_one/` | SentinelOne descriptions end with the marker line |
| `fixtures/platforms/sysdig/rule-sysdig-complete-1.1.*.json`, `rule-sysdig-minimal-1.1.create.api.json` | The Sysdig marker tag, last of the tags; the tuning golden carries none |

`scripts/inflight_deployment_fixtures.py`, `scripts/inflight_name_keyed_fixtures.py` and their tests check them. `scripts/test_rfc_0041.py` checks that every adopting platform's "Pull-request staging" section names its three codes, its cap failing closed, and its delete call, and that the six derived-address platforms have a section.

### 12. Upgrade

Nothing to migrate: shards are unchanged and the record starts empty. There is no gate: refusing staging creates until the workflow is regenerated would bring the bug back for every user who has not regenerated. A new binary under an old workflow creates idempotently through adoption, but publishes no record and runs no cleanup, so staging copies of closed pull requests stay; `opentide setup ci --check` and `opentide doctor` warn when the workflow lacks `staging_cleanup` or the staging job's publish step.

1. Upgrade opentide and rerun `opentide setup ci`: the staging job gains write access and the publish step, and `staging_cleanup` is added (GitHub: the `closed` pull-request event; GitLab and Azure: a schedule, and a token that can read merge or pull requests if retire-staging is to ask the forge).
2. On SentinelOne, CrowdStrike, Sysdig, and Graylog 6.3 to 7.1, the first deploy after upgrading adds the marker to every rule it updates. A rule deployed before carries no marker until then, so a pull-request run cannot adopt a copy made before the upgrade; it has a binding in the shard anyway, so no lookup happens for it. Drift reports those rules' descriptions as different until the next deploy.
3. Remove any "deploy these platforms to production only" workaround; a tenant may accept `PREVIEW` on every platform.

## Drawbacks

- **Listing cost.** A run lists each tenant once when a rule has no binding. On large tenants without a server-side filter (Datadog, CrowdStrike, Bitdefender, Google SecOps, Exabeam) that is `ceil(rules/page)` requests, and on Google SecOps it carries every rule's text. Runs where every rule is bound make none.
- **Write access for the staging job.** `deploy_staging` now pushes to the default branch, as `inflight_shards` does; a compromised staging job could write `.opentide/inflight/`. It never commits `.opentide/states/`.
- **More commits on the default branch** from staging runs and cleanup, each `[skip ci]`.
- **The marker is visible.** A description line on SentinelOne and CrowdStrike (and Graylog 6.3 to 7.1) that a person could edit away; a rule without its marker is not adopted, and the record or shard still covers it.

### Risks

| Risk | Mitigation |
|------|------------|
| Eventual consistency: a listing right after a create misses the rule | The record, written right after the create, is read before any lookup on the next run; a lookup is only made without a binding |
| Two open pull requests edit one rule | They share the remote rule through the marker or the record; `changes` lists both; the copy is deleted only when the last closes unmerged; the tenant holds the last run's version, as drift already expects of `PREVIEW` tenants |
| A tenant accepts both strategies | Only a merged change's binding is folded; an unmerged copy is retired, never folded over production's. A production run that adopts the pull request's copy by marker records it in the shard; fold then drops the same id from the record. The existing lock and warning rules of [workspace](../specs/workspace.md#tenants-that-accept-both-strategies) are unchanged |
| A person copies a rule including its marker | `<platform>_rule_duplicated`: nothing is written until a person removes one |
| A server-side filter tokenises or narrows wrongly | No unverified filter is sent; every listing reads every rule and the client matches exactly |
| A renamed Sysdig rule with its record lost | The old-name copy is orphaned and retire-staging cannot see it; the platform spec states it |
| The forge cannot be asked whether a change closed | Age-based retirement after `inflight_max_age`, as stale shards |
| A pull-request run deletes or replaces production's rule on a tenant that accepts both strategies | Row 3c: a run that cannot persist state never deletes, unbinds, or replaces a shard binding |
| A push run without `RELEASE` (a branch pipeline) deploys to staging | It records nothing and nothing retires its copies: a stated limitation; setup generates staging deploys on pull and merge requests only |
| An unpaged listing (Exabeam) is silently capped by the server | Stated in the platform spec: a count or paging member that disagrees fails the lookup; otherwise an accepted, unverified risk |

## Alternatives

| Alternative | Why not |
|-------------|---------|
| **Keep refusing** (today) | Half the platforms never preview a rule before production; that is the bug |
| **Commit staging state from the pull-request branch** (shards on the head branch) | The branch's shard is wrong for production after merge (staging ids on the staging tenant only, but merged into `main` with conflicts between concurrent pull requests), is lost when the branch is closed unmerged, and the head branch of a fork cannot be pushed to |
| **Adoption only, no record** | Eventual consistency of vendor listings and name-marker renames create duplicates; nothing knows what a closed pull request left |
| **Record only, no marker** | A run that cannot publish (fork, lost write-back) duplicates on rerun, and a lost shard in production still duplicates |
| **Record the staging ids in the inflight shard** (`.opentide/inflight/<uuid>.json`) | One shard per rule holds only the last pull request's object, and `generate inflight prune` deletes it when the version catches up, before the ids are folded; mixing a preview overlay and deployment ids in one file couples two lifecycles |
| **A tenant per pull request** | Most vendors cannot create tenants on demand; out of scope for every platform here |
| **Match by title** | Titles are not unique on Graylog, Datadog, or CrowdStrike, and substring filters make it worse; RFC 0010's reason stands for titles |
| **Adopt any unrecorded Falco definition or Splunk macro by key** | Breaks their ownership rule; a hand-made staging entry would be taken over and later deleted |

## Unresolved questions

1. **SentinelOne `description__contains` semantics.** Whether it matches `opentide:` as a plain substring (not tokenised), and whether a site-scoped token lists only its site. Position: the filter is not sent; the listing reads every rule of the scope (100 per page, cap 100 pages, the cap failing the lookup), and the client re-checks exactly, including the scope id; a test plan item checks the filter against a console, and only if it matches as a substring may the connector add it.
2. **CrowdStrike FQL.** Which members `filter` and `q` match. Position: no filter; every rule is read (cap 100 pages of 100).
3. **Google SecOps view.** Whether BASIC carries `metadata`. Position: FULL; switch to BASIC if confirmed, which cuts the cost.
4. **Graylog 6.3 to 7.1 descriptions.** Whether the description paragraph survives a round trip. Position: as specified; confirmed by the Docker stack.
5. **Bitdefender listing.** Whether `getCustomRulesList` returns `tags` verbatim and covers partner child companies. Position: an answer without `tags` is `bitdefender_rule_lookup_failed`, never "none".
6. **Exabeam listing.** Whether the unfiltered listing returns every rule, unpaged, with full descriptions. Position: a non-empty listing with no `description` strings is `exabeam_rule_lookup_failed`.
7. **Forge access on GitLab and Azure.** Which token the scheduled `staging_cleanup` uses to ask whether a change closed. Position: an optional variable; without it, age-based retirement.
8. **Sysdig appends on retire.** Whether deleting one change's append by id leaves other appends of the same name intact. Position: retire deletes an unmerged append by id after reading it (same kind, name, and append, not Sysdig-managed, bound by no state file or other record), like any entry; a live test confirms the other appends survive.

## Test plan

Per platform, on recorded HTTP fixtures (cassettes) in opentide, with `GITHUB_ACTIONS=true GITHUB_EVENT_NAME=pull_request` (opentidehq/opentide#4228 contract item 7):

1. A new rule is created and its marker sent (the body golden carries it).
2. A rerun with the inflight id record updates by id; no listing is made.
3. A rerun with the record lost adopts by marker: one listing, `<platform>_rule_adopted`, the id recorded.
4. Two matches fail `<platform>_rule_duplicated` with no write.
5. A failed listing (a `500` after retries, an unreadable answer, past the page cap) creates nothing: `<platform>_rule_lookup_failed`.
6. `DISABLEMENT` and `DELETION` with no binding adopt and disable or delete; none found is `external_id_missing`.
7. Fold: a merged change's binding on a tenant that accepts `RELEASE` moves into the shard; a different id in the shard is displaced into `duplicates`; a binding held only by open changes stays; a change the forge reports open is never marked merged on version alone; a stacked change merged into another base is closed.
8. Fold on a `PREVIEW`-only tenant: the binding stays in the record with `merged: true`, and a later pull request reads it.
9. Retire: a closed change's only binding is deleted and removed, whether or not the default branch holds the rule; a binding shared with an open or merged change is kept; `duplicates` are deleted; the ownership check leaves a rule another shard or record binds, or one without this rule's marker; a failed delete keeps the binding with `staging_retire_failed`.
10. An unmerged binding on a tenant that accepts `RELEASE` whose shard holds another id is retired, never folded over production's.
11. Lookups never adopt an id listed under `displaced` or `duplicates`.
12. Reopen: a pull request closed (copy deleted) and reopened creates one new copy; one closed while its copy's delete failed adopts the surviving copy by marker.
13. Two pull requests creating the same rule at once: the second adopts the first's copy (or, before the first's listing shows it, the replay of their records finds two ids, keeps one, moves the other to `duplicates`, and reports `deployment_state_conflict`).
14. A Sysdig rename in a pull request on a tenant that accepts both strategies: the new rule is created and recorded, the shard's rule is left (`deployment_state_shard_kept`), and after merge the fold displaces the old id into `duplicates` and `staging_cleanup` deletes it.
15. A stacked pull request (based on another pull request's branch) that merges into its base: retire and fold treat it as closed; its base's pull request keeps the copy if it lists it.
16. A `DELETION` in a pull request of a rule the shard binds on a tenant that accepts `RELEASE` sends nothing (`deployment_state_shard_kept`); on a `PREVIEW`-only tenant it deletes through the record's binding.
17. Production on a tenant that accepts both strategies updates a Falco or Splunk entry a record names for an open change, without `*_name_taken`.
18. A plugin (non-adopting) platform still refuses with `deployment_state_unpersisted`.
19. Retire on a tenant that accepts `RELEASE` leaves a rule (or derived address, or name-keyed key) the default-branch tip deploys there, removes the binding, and logs `staging_retired` as left; a failed ownership check does the same and exits 0.
20. A `displaced` rule deployed before the marker is deleted by `staging_cleanup`.
21. Without the forge, a version-merged binding never displaces a shard binding: its id goes to `duplicates`.
22. Production updating a name-keyed entry a record names writes it into the state file; the next fold drops the record's copy.

Against real tenants (the unresolved questions): a SentinelOne site with two rules whose descriptions contain `opentide:`; a CrowdStrike tenant listing more than 100 rules; a Google SecOps instance comparing BASIC and FULL; the Graylog Docker stacks for 6.3, 7.0, 7.1, 7.2; a GravityZone tenant with a partner child company. In each: create from a pull request, rerun with the record deleted, close unmerged, and check the tenant holds no copy.

The #4229 check (an `xtask` test beside `xtask/tests/platform_docs.rs`) fails while any registry platform refuses a pull-request create.

## References

- [opentidehq/opentide#4228](https://github.com/opentidehq/opentide/issues/4228), its plan and contract (comment 7920359745), and [#4229](https://github.com/opentidehq/opentide/issues/4229)
- [opentidehq/specifications#234](https://github.com/opentidehq/specifications/issues/234), the spec-change issue
- [RFC 0010](0010-deployment-external-ids.md), [RFC 0016](0016-bitdefender-gravityzone-platform.md), [RFC 0017](0017-graylog-platform.md), [RFC 0018](0018-exabeam-platform.md), [RFC 0019](0019-google-secops-yara-l.md), [RFC 0024](0024-drift-detection.md), [RFC 0027](0027-datadog-live-tenant-corrections.md), [RFC 0028](0028-sysdig-live-tenant-corrections.md), [RFC 0029](0029-falco-definitions.md), [RFC 0033](0033-splunk-search-macros.md)
- [RFC 0039 (draft, #224)](https://github.com/opentidehq/specifications/pull/224), open question 3
- opentide#554 (the staging duplicates that led to row 6)
