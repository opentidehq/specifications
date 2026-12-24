# RFC 0028: Sysdig 1.1, corrected from a live tenant

- **RFC:** 0028
- **Title:** Sysdig 1.1, corrected from a live tenant: policies by id and type, required policies, membership reconcile, renames, source names, write safety
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-10
- **Accepted:** 2026-12-10. The normative text is:
  - [specs/platforms/sysdig-1.1.md](../specs/platforms/sysdig-1.1.md) 1.3 (`platform::sysdig::1.1`), which replaces [specs/platforms/sysdig-1.0.md](../specs/platforms/sysdig-1.0.md), now deprecated at 1.2;
  - [specs/deployment-state.md](../specs/deployment-state.md) 1.13 (the Sysdig binding);
  - [specs/platforms/index.md](../specs/platforms/index.md) 1.15, [specs/validation.md](../specs/validation.md) 1.20, [specs/workspace.md](../specs/workspace.md) 1.7.
- **Issue:** [#132](https://github.com/opentidehq/specifications/issues/132)
- **Implementation:** epic [opentidehq/opentide#3459](https://github.com/opentidehq/opentide/issues/3459), with its sub-issues [#3446](https://github.com/opentidehq/opentide/issues/3446) to [#3457](https://github.com/opentidehq/opentide/issues/3457), and the opentidehq/skills companion [#3458](https://github.com/opentidehq/opentide/issues/3458).
- **Related:** [RFC 0014](0014-sysdig-falco-platform.md) (the 1.0 design, whose Policies research and rule identity this corrects), [RFC 0010](0010-deployment-external-ids.md) (deployment state), [RFC 0027](0027-datadog-live-tenant-corrections.md) (the same exercise for Datadog).
- **Supersedes in part:** RFC 0014's "Policies" research and its decision that deploy adds a rule to policies by name and never removes it from one.

## Summary

Sysdig 1.0 ([RFC 0014](0014-sysdig-falco-platform.md)) was written from Sysdig's Terraform provider and the Falco sources, without a tenant. A Sysdig Secure SaaS tenant in the EU3 region, read and probed on 10 December 2026, contradicts it in six places, and each one leaves rules failing for good or silently not running:

1. policies are named by name, but a console rename breaks every rule that names one, and a name is unique only within a policy type;
2. a rule may deploy into no policy, and Sysdig runs a rule only through a policy;
3. deploy never removes a rule from a policy, so a rule moved from policy A to B keeps alerting from A, and deleting it fails because Sysdig refuses to delete a rule a policy holds;
4. a rename is sent as an update, and Sysdig keeps the old name while answering `200`;
5. `aws_cloudtrail`, the source name 1.0 lists, is accepted by Sysdig and never run;
6. Sysdig applies a policy `PUT` with a stale `version` (a lost update) and drops a rule `PUT` with one while answering `200`.

This RFC introduces `platform::sysdig::1.1` (display name **Sysdig Secure**, identifier `sysdig`) in [specs/platforms/sysdig-1.1.md](../specs/platforms/sysdig-1.1.md). Deploy still goes through the Sysdig Secure runtime API, `/api/secure/rules` for the rule and `/api/v2/policies` for its policies, never the Public (Next-Gen) API, which has no custom rule or policy write. The identity model is unchanged, a Sysdig-assigned integer rule id in deployment state, but the binding now also records the rule's name and the policy ids deploy recorded for it, so that every deploy can reconcile membership and a dry run can see a rename.

The change is **breaking**: block `policies` change from names to integer ids, the tenant's `policies` from a list to a table keyed by policy type, `aws_cloudtrail` is refused, and so is a rule with no policy. Each refusal carries a hint to run `opentide migrate`; [§12](#12-upgrade) lists them, with three more that need an edit by hand. A `platform::sysdig::1.0` block without those shapes keeps validating, but deploys under 1.1's rules: membership is reconciled, a rename is a replacement, and a delete first leaves every holding policy.

## Motivation

Detection engineers who deploy Falco rules to Sysdig today cannot move a rule between policies, rename it, retire it, or deploy a CloudTrail rule that runs. Each of those either fails on every later deploy or reports success while Sysdig does something else. The table pairs each 1.0 statement with what the tenant does and what 1.1 specifies.

| sysdig-1.0 | What the tenant does (EU3, 2026-12-10) | Consequence under 1.0 | sysdig-1.1 |
|------------|----------------------------------------|-----------------------|------------|
| `policies` (block and tenant) are policy names, found in `GET /api/v2/policies` | Policy names change in the console; a name is unique only within a policy type | A rename fails every rule naming the policy (`sysdig_policy_missing`); a name can resolve to a policy of the wrong type | Integer ids; the tenant's policies keyed by type; names are labels ([§4](#4-block-fields), [§8](#8-tenant-setup)) |
| `policies` default to the tenant's `[]` | A rule in no policy never runs | A rule deploys, reports success, and never alerts | `sysdig_policy_required` ([§5](#5-validation)) |
| "Deploy MUST NOT remove a rule from a policy the block or the tenant does not name" | Deleting a rule a policy holds answers `400 still being used by policies` | A rule moved from A to B keeps alerting from A; `DELETION` and `--prune` fail forever | Reconcile against recorded ids; delete leaves every holding policy first ([§9](#9-deploy-lifecycle)) |
| "A renamed rule is renamed in each named policy" after a `PUT` | A rename `PUT` answers `200`, bumps `version`, keeps the old name | Policies are rewritten to a name no rule has; the rule drops out of every policy | A rename is a replacement ([§9](#9-deploy-lifecycle)) |
| `source` lists `aws_cloudtrail` and any `^[a-z][a-z0-9_]*$` | Sysdig's name is `awscloudtrail`; `aws_cloudtrail` is accepted, never validated or run, and hidden from listings | A CloudTrail rule deploys and never runs | Closed source registry of eleven sources, each with its policy type ([§6](#6-derived-fields-and-the-source-registry)) |
| `PUT /api/v2/policies/{id}` sends "the policy as read" | A stale-`version` policy `PUT` is applied; a stale-`version` rule `PUT` answers `200` and is dropped | Two deploys, or a deploy and a console edit, overwrite each other; an update can be lost silently | Read before and after each policy write; check each rule write's answer; retry `429` ([§9](#9-deploy-lifecycle)) |

Choices, with their reasons:

- **A new schema id, `platform::sysdig::1.1`, and a new spec file.** RFC 0027 corrected Datadog in place because no valid rule changed meaning. Here a block key changes type (names to integers) and a value that validated is refused, which [AGENTS.md](../AGENTS.md) calls a breaking object change: new file, old file deprecated, not deleted. It costs opentide nothing, since deploy does not branch on a block's `schema`. Whether every breaking platform correction should take a new id is left to the specifications ([question 1](#unresolved-questions)).
- **A 1.0 block is read under 1.1.** The 1.0 deploy rules are the defects this RFC fixes, the tenant setup and deployment state are per tenant rather than per block, and a 1.0 block that names no policy by name and uses a registry source means the same under both. Keeping a 1.0 deploy path would keep the bugs.
- **Ids, not names, for policies.** Sysdig's ids are stable across console renames and unique per tenant; names are neither. The editor writes the name as a trailing comment so a reader still sees it.
- **Keyed by policy type in the tenant.** A rule can only join a policy of its source's type ([V12](#live-findings)), so the type is the natural key: a tenant with CloudTrail and syscall rules names a default per type, and a rule picks its entry through its source.
- **Membership recorded in deployment state.** Without a record, deploy cannot tell a policy it added the rule to from one a person did, and cannot leave the first without touching the second. Deployment state is already the only record of what opentide created ([deployment-state](../specs/deployment-state.md)).

## Research

### Sources

| Label | Source | Date |
|-------|--------|------|
| `[live]` | Sysdig Secure SaaS, EU3 (`app.eu3.sysdig.com`), one tenant, read with `GET` and probed with writes on scratch rules | 2026-12-10 |
| `[live-read]` | The same tenant, `GET` only, while this RFC was written (policy and rule shapes, counts) | 2026-12-10 |
| `[tf]` | Sysdig's Terraform provider, `draios/terraform-provider-sysdig`, `sysdig/internal/client/v2/{rules,policies}.go`: the paths and payloads RFC 0014 used | as cited by RFC 0014 |
| `[falco]` | Falco plugins (`falcosecurity/plugins`): cloudtrail 0.17.1 (source `aws_cloudtrail`), gcpaudit 0.8.1, k8saudit 0.18.0, okta 0.12.0, github 0.10.1, json 0.7.4 | read 2026-12-10 |
| `[docs]` | Sysdig, [Falco Reference Library](https://docs.sysdig.com/en/sysdig-secure/falco-reference-library/): a field page per source (`aws-cloudtrail/`, `azure/`, `entra/`, `gcp-audit/`, `kube-audit/`, `okta/`, `github/`, `guardduty/`), each with the `json.value[…]` and `jevt.*` JSON class | read 2026-12-10 |
| `[docs]` | Sysdig, [Manage threat detection rules](https://docs.sysdig.com/en/sysdig-secure/manage_threat_detection_rules/): the condition language; `anyof`, `allof`, `oneof` for agentless sources only; `pmatch`, `intersects`; transformers `tolower`, `toupper`, `b64`, `basename`, `len`, `val()`; managed policies cannot take added rules | read 2026-12-10 |
| `[tf]` (current) | `draios/terraform-provider-sysdig` at commit `a789771` (2026-12-09): `sysdig_secure_rule_falco.source` accepts `syscall`, `k8s_audit`, `aws_cloudtrail`, `gcp_auditlog`, `azure_platformlogs`, `awscloudtrail`, `okta`, `github`, `guardduty`; policy `type` values `falco`, `k8s_audit`, `aws_cloudtrail`, `awscloudtrail`, `gcp_auditlog`, `azure_platformlogs`, `okta`, `github`, `malware`, `drift`, `aws_machine_learning`, `machine_learning`, `guardduty`, `awscloudtrail_stateful`; policies reference rules by name; a rule's `name` is ForceNew (a rename replaces); lookup by name and type; retries `429`, `5xx`, and `409`, `POST` included; `?skipPolicyV2Msg=true` on mutations, then one `POST /api/v2/policies/actions?action=forwardPolicyV2Msg` | read 2026-12-10 |
| `[ibm]` | IBM Cloud Workload Protection, [API reference](https://cloud.ibm.com/apidocs/workload-protection): the only public copy of the Sysdig Secure rules and policies API; documents `409` for a stale `version` | read 2026-12-10 |

Sysdig does not document `/api/secure/rules` or `/api/v2/policies` in its own public API reference; IBM's copy and the Terraform provider are the published references. Where they and the tenant differ (a stale `version`: `409` documented, `200` observed), the spec handles both. `azure_entra`, `windows`, and `observation` appear in no public enum: the tenant's own rules are the evidence for them.

### Transport and authentication

| Item | Value |
|------|-------|
| Base URL | The region's Secure URL; EU3 is `https://app.eu3.sysdig.com` (missing from 1.0's list) |
| Authentication | `Authorization: Bearer <api_token>`, a Sysdig Secure API token |
| Least privilege | A role that can read and write custom rules and edit runtime policies on the team that owns the policies (Advanced User or Admin among the default roles) |
| Error shape | `400` with a message (`still being used by policies`, `refers to a rule that does not exist`, `can not be created in or modified by individual updates`, `filter_check called with nonexistent field`); `404` for a missing id; `409` for a stale `version` in Sysdig's reference (`[ibm]`), `200` on the tenant |
| Rate limit | 1,000 requests per window per token, reported in `X-Ratelimit-*` headers; `429` says "retry in 5 seconds" |
| Dry run | None. `?dryRun=true` on `POST /api/secure/rules` still creates the rule |

### Methods used

| Method and path | Used for | Shape |
|-----------------|----------|-------|
| `POST /api/secure/rules` | Create | `{name, description, tags, details: {ruleType: "FALCO", append, source, condition: {condition, components: []}, output, priority, exceptions, minimumEngineVersion}}` |
| `GET /api/secure/rules/{id}` | Read before update; the name before delete | The rule with `id`, `version`, `origin`, `details`; `details.priority` upper case; `details.source` absent for `syscall` |
| `PUT /api/secure/rules/{id}` | Update | The create body plus `id` and `version` |
| `DELETE /api/secure/rules/{id}` | Delete | — |
| `GET /api/secure/rules/summaries` | Snapshot | Per name: `ids`, `name`, `ruleType`, `source`, `tags`, `publishedBys` |
| `GET /api/secure/rules/groups?name=` | Name check | The rules of that name (a rule and its tunings), with `details` |
| `GET /api/v2/policies` | Preflight, holders, snapshot | A bare array of every policy, each with every rule name |
| `GET`, `PUT /api/v2/policies/{id}` | Join and leave | `{id, name, type, version, origin, templateId, ruleNames, rules: [{ruleName, enabled, …}], scope, severity, actions, notificationChannelIds, …}` |
| `GET /api/secure/falco/macros/summaries`, `…/lists/summaries`, `…/groups?name=` | Snapshot | Names, then the definition per name |
| `GET /api/settings/falco/filters?eventSource=` | Field catalogue, generated into opentide | Per field: `name`, `description`, `type`, `operators`, `modifierOperators` ([V23](#live-findings)) |
| `POST /api/v2/policies/actions?action=forwardPolicyV2Msg` | Batched agent update (MAY) | — (`[tf]`; writes then carry `?skipPolicyV2Msg=true`) |

### Live findings

| # | Finding | Label | Evidence |
|---|---------|-------|----------|
| V1 | A rule `PUT` without `version` is refused | `[live]` | `400` |
| V2 | A rule `PUT` with a stale `version` is dropped | `[live]` | `200`, the rule unchanged |
| V3 | Rule names are immutable | `[live]` | A `PUT` with a new name answers `200`, raises `version`, keeps the old name |
| V4 | Rule names are unique among rules with `append: false`, Sysdig's own included | `[live]`, `[live-read]` | Create with a taken name is refused; *Terminal shell in container*, the name of 1.0's own example, is a Sysdig rule on the tenant |
| V5 | Sysdig refuses to delete a rule a policy holds | `[live]` | `400 still being used by policies` |
| V6 | `GET /api/v2/policies` is a bare array | `[live]`, `[live-read]` | 46 policies, about 383 KB |
| V7 | A policy holds its rules by name only | `[live-read]` | `ruleNames: ["…"]` and `rules: [{ruleName, enabled, createdOn, modifiedOn, ruleCreatedOn, ruleModifiedOn}]`; no rule id anywhere |
| V8 | Twelve policy types | `[live-read]` | `falco` 8, `awscloudtrail` 5, `gcp_auditlog` 4, `azure_platformlogs` 4, `okta` 4, `github` 4, `windows` 4, `azure_entra` 4, `k8s_audit` 3, `guardduty` 3, `awscloudtrail_stateful` 2, `malware` 1 |
| V9 | Policy names are unique only per type | `[live]` | Two policies of different types may share a name |
| V10 | A policy `PUT` with a stale `version` is applied | `[live]` | `200`, the earlier change overwritten (a lost update); without `version`, `400` |
| V11 | Most policies are Sysdig-managed, and take no custom rules | `[live]`, `[live-read]`, `[docs]` | By the provider's definition, `isDefault` or `templateId` other than 0: 43 of 46 at this RFC's read, by that definition and by `templateId` above 0 alike (44 in the earlier survey of the same day); Sysdig's docs and provider agree a managed policy cannot take added rules |
| V12 | A policy runs only rules of its type's sources | `[live]` | Joining a rule of another source answers `400 refers to a rule that does not exist` |
| V13 | Eleven sources, by Sysdig's own rule counts | `[live-read]` | `syscall` 354, `awscloudtrail` 325, `azure_platformlogs` 234, `gcp_auditlog` 92, `k8s_audit` 76, `windows` 54, `observation` 46, `okta` 36, `azure_entra` 33, `github` 28, `guardduty` 24 |
| V14 | `aws_cloudtrail` is accepted and never run | `[live]` | Create answers `200`; the rule is not validated, never fires, and is missing from the summaries and from `groups?name=` |
| V15 | Which type holds which source | `[live-read]` | From every policy's `ruleNames`: `falco` holds `syscall` (no `source` field) and `observation`; every other source sits in the type of the same name |
| V16 | `awscloudtrail_stateful` and `malware` hold no rule of the rules API | `[live-read]` | Their `ruleNames` name no rule of the summaries |
| V17 | The tenant defines far more macros and lists than upstream Falco | `[live-read]` | 905 macros and 385 lists, against 379 and 141 in `falcosecurity/rules` |
| V18 | Create runs a server-side validation | `[live]` | Against Linux agent 14.8.2, Windows agent 1.3.0, and falcocloud 0.1.5 |
| V19 | There is no dry run | `[live]` | `?dryRun=true` creates the rule |
| V20 | `429` on a burst | `[live]` | `X-Ratelimit-*` headers; the message says to retry in 5 seconds |
| V21 | `source: windows` custom rules are accepted and validated | `[live]` | Validated by Windows agent 1.3.0; a field typo is `400` `filter_check called with nonexistent field` |
| V22 | `source: observation` custom rules are refused | `[live]` | `400` `Rules with a source=observation can not be created in or modified by individual updates`; only Sysdig-managed policies hold them |
| V23 | The tenant serves a field reference per source | `[live]` | `GET /api/settings/falco/filters?eventSource=<source>` answers `name`, `description`, `type`, `operators`, `modifierOperators` per field: `syscall` 302, `awscloudtrail` 96, `azure_entra` 96, `guardduty` 105, `k8s_audit` 81, `okta` 70, `github` 41, `windows` 154, `azure_platformlogs` 5, `gcp_auditlog` 6 (whose docs pages list 17 and 25); an unknown source answers the union, 1,023 |
| V24 | Sysdig's own rules use undocumented event types | `[live-read]` | `evt.type` values such as `dns` |

### What the tenant leaves open

- Fields of `observation` (`obs.occurs[…]`, `obs.link[…]`), which no public document describes ([question 8](#unresolved-questions)).
- Whether batching agent updates with `skipPolicyV2Msg` works on the tenant ([question 9](#unresolved-questions)).
- Whether a policy's `type` can change ([question 6](#unresolved-questions)).
- Whether a rule `PUT` changes `details.source` ([question 4](#unresolved-questions)).
- Whether deleting a tuning is refused while a policy holds the tuned rule's name ([question 5](#unresolved-questions)).
- The length of the rate-limit window ([question 7](#unresolved-questions)).

### Reproducing

The read-only findings (V6 to V8, V11, V13, V15 to V17, V23, V24) need only `GET`s with a Secure API token:

```sh
curl -s -H "Authorization: Bearer $SYSDIG_SECURE_API_TOKEN" "$SYSDIG_URL/api/v2/policies" | jq 'group_by(.type) | map({type: .[0].type, n: length})'
curl -s -H "Authorization: Bearer $SYSDIG_SECURE_API_TOKEN" "$SYSDIG_URL/api/secure/rules/summaries" | jq 'group_by(.source) | map({source: .[0].source, n: length})'
```

The write findings (V1 to V5, V9, V10, V12, V14, V18 to V22) need a scratch rule and a scratch policy; the [test plan](#test-plan) lists each probe.

## Detailed design

The normative text is [specs/platforms/sysdig-1.1.md](../specs/platforms/sysdig-1.1.md); where this RFC and the spec differ, the spec wins. The Falco language, the expansion of block macros and lists, the derived name, description, priority, tags, and output are 1.0's, unchanged but for the renamed source.

### 1. Affected specs

| Spec | Version | Change |
|------|---------|--------|
| [specs/platforms/sysdig-1.1.md](../specs/platforms/sysdig-1.1.md) | new, 1.2, `platform::sysdig::1.1` | Everything below |
| [specs/platforms/sysdig-1.0.md](../specs/platforms/sysdig-1.0.md) | 1.1, now `deprecated` | A callout to 1.1; the membership requirement (its line 41) now points to 1.1's reconcile |
| [specs/deployment-state.md](../specs/deployment-state.md) | 1.12 to 1.13 | The Sysdig binding `{id, policies, replaces?}`; the bare 1.0 id still reads; the JSON Schema gains `sysdigTenants` |
| [specs/platforms/index.md](../specs/platforms/index.md) | 1.14 to 1.15 | The Sysdig rows point to 1.1; `platform::sysdig::1.1` is the generated `schema` |
| [specs/validation.md](../specs/validation.md) | 1.19 to 1.20 | The fixture checker's Sysdig codes and the five invalid fixtures |
| [specs/workspace.md](../specs/workspace.md) | 1.6 to 1.7 | `.opentide/catalogs/sysdig/<tenant>/` |
| [specs/objects/rule-1.0.md](../specs/objects/rule-1.0.md), [rule-1.1.md](../specs/objects/rule-1.1.md) | unchanged | The `sysdig` row names `platform::sysdig::1.1` |
| Vocabularies | none | — |

### 2. Complete block

Every key the spec defines for a new rule, shared keys included, equal to [rule-sysdig-complete-1.1.yaml](../fixtures/valid/rule-sysdig-complete-1.1.yaml) (a test). `append_to_rule` turns a block into a tuning and excludes `name`, `source`, `output`, `priority`, and `policies`; the tuning fixture [rule-sysdig-tuning-1.0.yaml](../fixtures/valid/rule-sysdig-tuning-1.0.yaml) shows it.

```yaml
configurations:
  sysdig:
    enabled: true                                # shared: active for deploy
    schema: platform::sysdig::1.1                # shared: this revision
    status: STAGING                              # shared, required: picks the strategy (PREVIEW here)
    name: Terminal shell in container (opentide) # shared: the Falco rule name (Sysdig's "name"); Sysdig already has the plain name
    flags: [container]                           # shared: matched by modifiers
    tenants: [sysdig-eu3]                        # shared: one tenant, because policies are tenant ids
    contributors: [Detection Engineering]        # shared: credits
    source: syscall                              # details.source: a registry source custom rules may use
    condition: >                                 # details.condition.condition, after expansion
      spawned_process
      and container
      and shell_procs
      and proc.tty != 0
      and container_entrypoint
      and not container.image.repository in (allowed_debug_images)
      and not ci_shell
    output: >                                    # details.output, lines joined with single spaces
      A shell was spawned in a container with an attached terminal |
      user=%user.name process=%proc.name parent=%proc.pname
      command=%proc.cmdline terminal=%proc.tty container_id=%container.id
      image=%container.image.repository
    priority: WARNING                            # details.priority, sent lower case
    tags: [container, shell]                     # tags, before the derived ones
    exceptions:                                  # details.exceptions, as written
    - name: known_shell_parents
      fields: [proc.pname, container.image.repository]
      comps: ['=', startswith]
      values:
      - [kubectl, registry.example.com/ops/]
    macros:                                      # expanded into the condition, never sent
    - name: ci_shell
      condition: proc.pname in (ci_runners)
    lists:                                       # expanded into the condition, never sent
    - name: allowed_debug_images
      items: [busybox, registry.example.com/ops/toolbox]
    - name: ci_runners
      items: [gitlab-runner, buildkite-agent]
    policies:                                    # policy ids (ruleNames of each); replaces the tenant's falco list
    - 103  # opentide container detections
    minimum_engine_version: 17                   # details.minimumEngineVersion
```

### 3. Minimal block

[rule-sysdig-minimal-1.1.yaml](../fixtures/valid/rule-sysdig-minimal-1.1.yaml). It sets no `policies`, so it joins `tenants.setup.policies.falco`, the policy type of `syscall` ([golden](../fixtures/platforms/sysdig/rule-sysdig-minimal-1.1.create.api.json)):

```yaml
configurations:
  sysdig:
    enabled: true
    schema: platform::sysdig::1.1
    status: PRODUCTION
    condition: evt.type in (execve, execveat) and evt.dir = < and proc.name = nc
```

Deploy sends the rule named after the opentide rule, priority `warning` from `alert_severity: Medium`, the `syscall` default output, and the tags `maturity_stable` and the tenant's, then joins policy 101.

### 4. Block fields

Shared keys are as in [platforms](../specs/platforms/index.md#shared-platform-block); `status` is required.

| Key | Type | Required | Default | Allowed values | Sysdig property | Notes |
|-----|------|----------|---------|----------------|-----------------|-------|
| `condition` | string | new rule | — | a Falco condition | `details.condition.condition` | With `append_to_rule`, appended text (`and not …`) |
| `append_to_rule` | string | optional | null | an existing rule name | `name`, with `details.append: true` | A tuning |
| `source` | string | optional | `syscall` | the [registry](#6-derived-fields-and-the-source-registry) sources but `observation` | `details.source` | **Changed**: closed set; `aws_cloudtrail` refused; `observation` managed-only |
| `output` | string | optional | derived | a Falco output template | `details.output` | — |
| `priority` | string | optional | derived | eight Falco priorities, `INFO` | `details.priority` | Sent lower case |
| `tags` | list[string] | optional | null | — | `tags` | Before the derived tags |
| `exceptions` | list | optional | null | Falco exceptions | `details.exceptions` | — |
| `macros` | list | optional | null | `{name, condition}` | none: expanded | — |
| `lists` | list | optional | null | `{name, items}` | none: expanded | — |
| `policies` | list[integer] | optional | the tenant's policies for the source's type | non-empty, distinct, each at least 1 | a policy's `ruleNames` and `rules` | **Changed**: ids, not names; `[]` refused |
| `minimum_engine_version` | integer | optional | null | at least 0 | `details.minimumEngineVersion` | — |

Tenant setup keys are in [§8](#8-tenant-setup).

### 5. Validation

Every code the block, the tenant setup, or a deploy can raise. Constraints are errors in `opentide validate`; the rest are reported where the table says.

| Code | Level | Source | Trigger | Message gist | Failing example | Fixture |
|------|-------|--------|---------|--------------|-----------------|---------|
| `sysdig_rule_shape` | error | Falco | no condition on a new rule; a tuning with nothing to append | a new rule needs a condition | `condition: ""` | unit tests |
| `sysdig_tuning_keys` | error | Falco | a tuning sets `output`, `priority`, `policies`, `source`, or `name` | a tuning inherits them | `append_to_rule: X` with `priority: ERROR` | [rule-sysdig-tuning-output.yaml](../fixtures/invalid/rule-sysdig-tuning-output.yaml) |
| `sysdig_priority` | error | Falco | not a Falco priority | not a Falco priority | `priority: HIGH` | unit tests |
| `sysdig_source_unknown` | error | Sysdig, [V13](#live-findings), [V14](#live-findings) | `source` outside the registry; replaces 1.0's `sysdig_source` | not a Sysdig source; fix-it `awscloudtrail` | `source: aws_cloudtrail` | [rule-sysdig-source-unknown.yaml](../fixtures/invalid/rule-sysdig-source-unknown.yaml) |
| `sysdig_source_managed_only` | error | Sysdig, [V22](#live-findings) | `source: observation` | Sysdig refuses custom observation rules | `source: observation` | [rule-sysdig-source-observation.yaml](../fixtures/invalid/rule-sysdig-source-observation.yaml) |
| `sysdig_policy_name` | error | opentide | a policy given by name, on the block or in the tenant setup | run `opentide migrate` | `policies: [Threat detection]` | [rule-sysdig-policy-name.yaml](../fixtures/invalid/rule-sysdig-policy-name.yaml) |
| `sysdig_policy_id` | error | opentide | an item that is not a positive integer, or repeated | not a Sysdig policy id | `policies: [0, 101, 101]` | [rule-sysdig-policy-id.yaml](../fixtures/invalid/rule-sysdig-policy-id.yaml) |
| `sysdig_policy_required` | error | Sysdig: a rule runs only through a policy | `policies: []`; with a tenant, a new rule whose resolved policies are empty | a rule needs a policy | `policies: []` | [rule-sysdig-policies-empty.yaml](../fixtures/invalid/rule-sysdig-policies-empty.yaml) |
| `sysdig_exception_shape` | error | Falco | exception fields, comps, values misaligned | do not align | `comps: ['=']` for two fields | [rule-sysdig-tuning-output.yaml](../fixtures/invalid/rule-sysdig-tuning-output.yaml) |
| `sysdig_definition_name` | error | Falco | a macro or list name that is not an identifier, or a keyword | not a name | `name: in` | unit tests |
| `sysdig_definition_duplicate` | error | Falco | a name defined twice | defined twice | a macro and a list named `shared` | unit tests |
| `sysdig_definition_order` | error | Falco | a macro names itself or a later macro | undefined macro | `a: b`, then `b: …` | engine |
| `sysdig_list_in_value` | error | Falco | a block list name inside a longer exception value | not a value list | `values: [[ci_runners-x]]` | engine |
| `sysdig_list_self_reference` | warning | Falco | a list names itself | kept as a literal | `items: [a, self]` in list `self` | engine |
| `sysdig_falco_not_deployed` | error | opentide, [RFC 0029](0029-falco-definitions.md) (added in sysdig-1.1 1.13) | a rule names a name `sysdig-falco.toml` defines for other tenants only, and neither the file, the tenant's snapshot, nor (without one) the bundled defaults define it for a tenant the rule deploys to | definition not deployed to the tenant | a rule with `tenants: [sysdig-us2]` naming a definition with `tenants: [sysdig-eu3]` | engine |
| `sysdig_falco_file_moved` | error | opentide, [RFC 0029](0029-falco-definitions.md) (added in sysdig-1.1 1.16) | `.opentide/configurations/platforms/sysdig-falco.toml` exists; the file of sysdig-1.1 1.13 to 1.15 is never read | move its `[[macros]]` and `[[lists]]` into `platforms/sysdig.toml` | a workspace upgraded from opentide 1.3.0 that kept the file | engine |
| `sysdig_tenant_policies` | error | opentide | configuration load: the tenant `policies` is not an array of `{ id, name?, description? }` tables with distinct ids (sysdig-1.1 1.12; first a type-keyed table) | bad shape | `policies = { falco = [{ id = 1 }] }` | unit tests (opentide) |
| `sysdig_policy_missing` | error; warning offline | Sysdig | a desired id is not on the tenant (`GET /api/v2/policies/{id}` is `404`) or not in the snapshot; preflight, deploy, `doctor --live`, `validate --live` | policy not found | `policies: [999]` | live |
| `sysdig_policy_type_mismatch` | error | Sysdig, [V12](#live-findings) | the policy's type is not the source's; validation when the snapshot knows the type, preflight otherwise | wrong policy type | a `syscall` rule into an `awscloudtrail` policy | snapshot, live |
| `sysdig_policy_managed` | error | Sysdig, [V11](#live-findings) | a target with `isDefault` or a `templateId` other than 0; managed policies take no custom rules | managed policy | a `templateId: 2` policy | snapshot, live |
| `sysdig_policy_renamed` | warning | Sysdig | the tenant's name differs from the setup's label | label differs | `name = "Threat detection"` for a policy now named otherwise | snapshot, live |
| `sysdig_policy_disabled` | warning | Sysdig | a desired policy, from the block or the tenant setup, is not enabled; preflight, `doctor --live`, validation from the snapshot; deploy still joins it (added in sysdig-1.1 1.5) | policy disabled; the rule runs once it is enabled | `policies: [101]` for a disabled policy 101 | snapshot, live |
| `sysdig_policy_unrecorded` | warning | opentide | a policy holds the rule and neither state nor the block names it | left alone | a membership made in the console | live |
| `sysdig_rule_name_taken` | error; warning offline | Sysdig, [V4](#live-findings) | the name is held by a rule that is not a tuning and not the one in state; preflight, `validate --live` | name taken | `name: Terminal shell in container` | snapshot, live |
| `sysdig_rule_write_dropped` | error | Sysdig, [V2](#live-findings), `[ibm]` | a rule `PUT` answered `200` without a higher `version` or the body sent, or `409` | write dropped | a concurrent console edit | live |
| `sysdig_policy_write_conflict` | error | Sysdig, [V10](#live-findings), `[ibm]` | a join or leave not there on read-back, or a `409`, and one retry did not land | write conflict | two deploys on one policy | live |
| `sysdig_rule_in_use` | error | Sysdig, [V5](#live-findings) | `DELETE` answers `400 still being used by policies` | still in a policy | a policy joined between the list and the delete | live |
| `sysdig_rate_limited` | error | Sysdig, [V20](#live-findings) | a `429` after 3 retries, on any method | rate limited | a burst | live |
| `sysdig_deploy_partial` | error | opentide | some of a rule's writes landed and some did not; lists both | partial deploy | a replacement stopped before its delete | live |
| `sysdig_rule_recreated` | warning | opentide | the bound rule was gone and was created again | recreated | a rule deleted in the console | live |
| `sysdig_rule_missing` | warning | opentide | the bound rule was gone on `DISABLEMENT` | binding removed | a rule deleted in the console | live |
| `sysdig_rule_shared` | warning | opentide (added in sysdig-1.1 1.28, [opentidehq/opentide#4534](https://github.com/opentidehq/opentide/issues/4534)) | a run that cannot persist state took a renamed-back rule to the shard's rule again, or renames its rule again (sysdig-1.1 1.29, [opentidehq/opentide#4575](https://github.com/opentidehq/opentide/issues/4575)), and another open change also lists the record binding of the change's own rule | renamed back: rule left for the other changes, this change leaves the list; renamed again: nothing written until the other change merges or closes | two pull requests on one renamed rule, one renamed back | live |
| `sysdig_create_unconfirmed` | error | opentide | a create with no answer or a `5xx`; not resent; the next run adopts the rule by its marker tag ([RFC 0041](0041-pull-request-staging.md)) | create unconfirmed | a timeout on `POST` | live |
| `sysdig_rule_adopted` | warning (log record) | opentide, [RFC 0041](0041-pull-request-staging.md) | a rule with no binding is listed by its exact name and adopted because it carries the marker tag `opentide_uuid:<uuid>` (never a tuning) | rule adopted | a pull-request rerun after the record was lost | live |
| `sysdig_rule_duplicated` | error | opentide, [RFC 0041](0041-pull-request-staging.md) | the lookup by name finds several rules carrying the marker | duplicate rules, ids named | two rules tagged `opentide_uuid:00000000-0000-4000-8003-000000000140` | live |
| `sysdig_rule_lookup_failed` | error | opentide, [RFC 0041](0041-pull-request-staging.md) | the lookup by name fails or is not a list of rules with ids; never a create | lookup failed | a `500` on `groups?name=` | live |
| `sysdig_rule_invalid` | error | Sysdig, [V18](#live-findings), [V21](#live-findings) | a `400` from server-side validation on a rule write | Sysdig's message | `filter_check called with nonexistent field` | live |
| `sysdig_tenant_unauthorized` | error | Sysdig | `401` or `403`; the tenant stops | token refused | a revoked token | live |
| `sysdig_tenant_unreachable` | error | opentide | DNS, TLS, timeout; the tenant stops | unreachable | a wrong `url` | live |
| `sysdig_request_failed` | error | Sysdig | any other answer | status and message | a `500` on a policy `PUT` | live |
| `sysdig_forward_failed` | warning | `[tf]` | the batched `forwardPolicyV2Msg` failed (MAY) | agents update at their next sync | a `500` on the forward | live |

Engine codes on a Sysdig block. The first three are opentide's existing Falco codes, with the severity a Sysdig block gives them. `falco_modifier_unsupported` is new: `falco_operator_type` reports an operator that a field's type refuses, while this is a modifier that a source refuses, so the two would not share a fix-it.

| Code | Level | Source | Trigger | Message gist | Failing example | Fixture |
|------|-------|--------|---------|--------------|-----------------|---------|
| `falco_unknown_macro` | error with a snapshot, warning without | opentide | a bare macro name the block, the snapshot, and the bundled defaults lack | undefined macro | `and not my_macro` | engine |
| `falco_unknown_list` | error with a snapshot, warning without | opentide | the same for a list | undefined list | `proc.name in (my_list)` | engine |
| `falco_modifier_unsupported` | error | `[docs]` | `anyof`, `allof`, `oneof` under `syscall` or `windows` | agentless sources only | `proc.name startswith anyof (ba, zs)` | engine |
| `falco_unknown_event` | warning under Sysdig (severity per platform) | [V24](#live-findings) | an `evt.type` the catalogue lacks | unknown event type | `evt.type = dns` | engine |
| `falco_bare_list_operand` | error | Sysdig, EU3 2026-12-11 (added in sysdig-1.1 1.6, opentidehq/opentide#3494) | under `k8s_audit`, `in`, `intersects`, or `pmatch` with a bare word or list name | put the list in parentheses | `ka.verb in create` | engine |

Generic codes the block can raise: `external_id_in_rule`, `external_id_missing`, the `deployment_state_*` codes, and the engine's Falco diagnostics ([sysdig-1.1](../specs/platforms/sysdig-1.1.md#falco-language)).

### 6. Derived fields and the source registry

Name, `description`, `priority`, tags, and output are derived as in 1.0: the shared `name` or the opentide rule's; the description with whitespace collapsed; the priority from `response.alert_severity`; block tags, ATT&CK technique ids and `mitre_<tactic>` tags, a maturity tag from the strategy, then tenant tags; a default output per source. The only change is the default output's key, `awscloudtrail` for 1.0's `aws_cloudtrail`.

The source registry is new, and closed. It is what Sysdig's own 1,302 rules use ([V13](#live-findings)), the policy type each source sits in ([V15](#live-findings)), and the field reference the engine checks fields against ([V23](#live-findings), `[docs]`):

| Source | Policy type | Custom rules | Field reference |
|--------|-------------|--------------|-----------------|
| `syscall` | `falco` | yes | libsinsp syscall fields; `eventSource=syscall` (302) |
| `observation` | `falco` | **no**, managed-only ([V22](#live-findings)) | none public (`obs.occurs[…]`, `obs.link[…]`) |
| `awscloudtrail` | `awscloudtrail` | yes | Sysdig `aws-cloudtrail/`: `ct.`, `s3.`, `ec2.`, `ecr.`, `iam.`, `aws.`; `eventSource=awscloudtrail` (96) |
| `azure_platformlogs` | `azure_platformlogs` | yes | Sysdig `azure/`: `azure.`, with `jevt.value[/ptr]`; `eventSource=azure_platformlogs` (5; docs 17) |
| `azure_entra` | `azure_entra` | yes | Sysdig `entra/`: `entra.`; `eventSource=azure_entra` (96) |
| `gcp_auditlog` | `gcp_auditlog` | yes | Sysdig `gcp-audit/`: `gcp.`; `eventSource=gcp_auditlog` (6; docs 25) |
| `k8s_audit` | `k8s_audit` | yes | Sysdig `kube-audit/`: `ka.`, `k8s.`; `eventSource=k8s_audit` (81) |
| `okta` | `okta` | yes | Sysdig `okta/`: `okta.`; `eventSource=okta` (70) |
| `github` | `github` | yes | Sysdig `github/`: `github.`; `eventSource=github` (41) |
| `windows` | `windows` | yes ([V21](#live-findings)) | `eventSource=windows` (154) |
| `guardduty` | `guardduty` | yes | Sysdig `guardduty/`: `guardduty.`; `eventSource=guardduty` (105) |

Every agentless source also takes the JSON classes `json.` and `jevt.`. The offline field lists are generated, dated, from `GET /api/settings/falco/filters?eventSource=` and the docs pages into opentide's bundled `data/catalogs/sysdig/`; the tenant serves only 5 fields for `azure_platformlogs` and 6 for `gcp_auditlog`, so the docs pages fill those two (17 and 25 fields). The same lists give each field's `modifierOperators`, which `falco_modifier_unsupported` follows. 1.0's catalogue named the upstream plugins' prefixes; the served lists above add `iam.` and `aws.` for CloudTrail, `k8s.` for `k8s_audit`, and the Sysdig-only sources. The docs pages are those of Sysdig's Falco Reference Library; `eventSource` is the parameter of `GET /api/settings/falco/filters`, with the field counts of 10 December 2026. An unknown `eventSource` answers the union of every source's 1,023 fields, so it cannot check a source outside the registry. `awscloudtrail_stateful` is AWS Behavioral Analytics (stateful rules of `/api/policies/v3/statefulRules`) and `malware` is hashes and YARA: neither holds a Falco rule ([V16](#live-findings)), and no source joins them.

### 7. Request

The YAML-to-wire mapping:

| Block | Wire |
|-------|------|
| shared `name`, else the rule `name` | `name` (immutable after create) |
| rule `description` | `description` |
| `tags` and the derived tags | `tags` |
| — | `details.ruleType: "FALCO"`, `details.append: false` |
| `source` | `details.source` |
| `condition`, with `macros` and `lists` expanded | `details.condition.condition`, `details.condition.components: []` |
| `output` | `details.output` |
| `priority` | `details.priority`, lower case |
| `exceptions` | `details.exceptions` |
| `minimum_engine_version` | `details.minimumEngineVersion` |
| `policies` | not in the rule: each id gets a policy `PUT` that adds the name to `ruleNames` and `{ruleName, enabled: true}` to `rules` |

For the complete block on tenant `sysdig-eu3` ([tenant.toml](../fixtures/platforms/sysdig/tenant.toml)), the first deploy sends, after the preflight, the create ([golden](../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.create.api.json)):

```json
{
  "method": "POST",
  "path": "/api/secure/rules",
  "body": {
    "name": "Terminal shell in container (opentide)",
    "description": "A shell was used as the entrypoint or exec point into a container with an attached terminal. Common when using kubectl exec in Kubernetes.",
    "tags": [
      "container",
      "shell",
      "T1059.004",
      "mitre_execution",
      "maturity_incubating",
      "managed_by_opentide",
      "opentide_uuid:00000000-0000-4000-8003-000000000140"
    ],
    "details": {
      "ruleType": "FALCO",
      "append": false,
      "source": "syscall",
      "condition": {
        "condition": "spawned_process and container and shell_procs and proc.tty != 0 and container_entrypoint and not container.image.repository in ( busybox, registry.example.com/ops/toolbox ) and not (proc.pname in ( gitlab-runner, buildkite-agent ))",
        "components": []
      },
      "output": "A shell was spawned in a container with an attached terminal | user=%user.name process=%proc.name parent=%proc.pname command=%proc.cmdline terminal=%proc.tty container_id=%container.id image=%container.image.repository",
      "priority": "warning",
      "minimumEngineVersion": 17,
      "exceptions": [
        {
          "name": "known_shell_parents",
          "fields": [
            "proc.pname",
            "container.image.repository"
          ],
          "comps": [
            "=",
            "startswith"
          ],
          "values": [
            [
              "kubectl",
              "registry.example.com/ops/"
            ]
          ]
        }
      ]
    }
  }
}
```

Then, for policy 103, `GET /api/v2/policies/103` (answered by [policy-103.get.json](../fixtures/platforms/sysdig/policy-103.get.json)), the join ([golden](../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.join.api.json)), and `GET /api/v2/policies/103` again to check that the name is there:

```json
{
  "method": "PUT",
  "path": "/api/v2/policies/103",
  "body": {
    "actions": [],
    "alertId": 107180,
    "alertVersion": 1,
    "createdOn": 1796000000000,
    "description": "Container rules deployed by opentide.",
    "enabled": true,
    "id": 103,
    "isDefault": false,
    "modifiedOn": 1796000000000,
    "name": "opentide container detections",
    "notificationChannelIds": [],
    "origin": "Secure UI",
    "ruleNames": [
      "Reverse shell from a web server (opentide)",
      "Terminal shell in container (opentide)"
    ],
    "rules": [
      {
        "createdOn": "2026-12-10T08:00:00.000000Z",
        "enabled": true,
        "modifiedOn": "2026-12-10T08:00:00.000000Z",
        "ruleCreatedOn": "2026-12-10T07:59:58.000000Z",
        "ruleModifiedOn": "2026-12-10T07:59:58.000000Z",
        "ruleName": "Reverse shell from a web server (opentide)"
      },
      {
        "ruleName": "Terminal shell in container (opentide)",
        "enabled": true
      }
    ],
    "scope": null,
    "severity": 0,
    "teamId": 1000,
    "templateId": 0,
    "templateVersion": "",
    "type": "falco",
    "version": 4,
    "versionId": "0.0.0"
  }
}
```

Deployment state then holds `{"id": "20482", "name": "Terminal shell in container (opentide)", "policies": [103]}` for the tenant. A later deploy reads `GET /api/secure/rules/20482` (here `version` 3) and, when the name read is the block's, sends the update ([golden](../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.update.api.json)); its answer must carry a `version` above 3 and the body sent:

```json
{
  "method": "PUT",
  "path": "/api/secure/rules/20482",
  "body": {
    "id": 20482,
    "version": 3,
    "name": "Terminal shell in container (opentide)",
    "description": "A shell was used as the entrypoint or exec point into a container with an attached terminal. Common when using kubectl exec in Kubernetes.",
    "tags": [
      "container",
      "shell",
      "T1059.004",
      "mitre_execution",
      "maturity_incubating",
      "managed_by_opentide",
      "opentide_uuid:00000000-0000-4000-8003-000000000140"
    ],
    "details": {
      "ruleType": "FALCO",
      "append": false,
      "source": "syscall",
      "condition": {
        "condition": "spawned_process and container and shell_procs and proc.tty != 0 and container_entrypoint and not container.image.repository in ( busybox, registry.example.com/ops/toolbox ) and not (proc.pname in ( gitlab-runner, buildkite-agent ))",
        "components": []
      },
      "output": "A shell was spawned in a container with an attached terminal | user=%user.name process=%proc.name parent=%proc.pname command=%proc.cmdline terminal=%proc.tty container_id=%container.id image=%container.image.repository",
      "priority": "warning",
      "minimumEngineVersion": 17,
      "exceptions": [
        {
          "name": "known_shell_parents",
          "fields": [
            "proc.pname",
            "container.image.repository"
          ],
          "comps": [
            "=",
            "startswith"
          ],
          "values": [
            [
              "kubectl",
              "registry.example.com/ops/"
            ]
          ]
        }
      ]
    }
  }
}
```

The other calls of the lifecycle:

| Step | Call | Body |
|------|------|------|
| Preflight, once per tenant run | `GET /api/v2/policies` | — |
| Preflight, before a create | `GET /api/secure/rules/groups?name=Terminal%20shell%20in%20container%20(opentide)` | — |
| Agent update (MAY, unconfirmed live) | each write above with `?skipPolicyV2Msg=true`, then one `POST /api/v2/policies/actions?action=forwardPolicyV2Msg` per tenant run | — |
| Leave | `GET`, then `PUT /api/v2/policies/{id}`, then `GET` | the policy as read, without the name in `ruleNames` and `rules` |
| Disable | the update, then a leave per recorded and desired policy | as above |
| Delete | `GET /api/secure/rules/20482`, a leave per policy whose `ruleNames` holds the name, `DELETE /api/secure/rules/20482` | — |

### 8. Tenant setup

[tenant.toml](../fixtures/platforms/sysdig/tenant.toml) (a test keeps them equal):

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

[[tenants.setup.policies]]
id = 101
name = "opentide runtime detections"
description = "Custom Falco rules for workloads and hosts."

[[tenants.setup.policies]]
id = 102
name = "opentide AWS detections"
```

| `tenants.setup` key | Type | Required | Default | Meaning |
|---------------------|------|----------|---------|---------|
| `url` | string | yes | — | The region's Secure URL; `https://app.eu3.sysdig.com` joins the list |
| `api_token` | string | yes | — | A `$ENV` reference to a Secure API token |
| `policies` | array of tables | no | empty | **Changed.** One `[[tenants.setup.policies]]` table per policy: `id` (required, an integer of at least 1, distinct), `name` and `description` (optional labels). Amended in sysdig-1.1 1.12; this RFC first keyed it by policy type |
| `tags` | list[string] | no | `[]` | Added to every rule |
| `ssl` | bool | yes | — | TLS verification |

*Amended in sysdig-1.1 1.12, 2026-12-11.* A rule whose block sets no `policies` joins the listed policies whose type, read from the tenant, is the type its source joins: a `syscall` rule joins the `falco` ones, an `awscloudtrail` rule the `awscloudtrail` ones. A listed policy of another type is not joined, and is no error. None is `sysdig_policy_required`. The table keyed by policy type this RFC first gave fails with `sysdig_tenant_policies`, with no migration. A block's `policies` replace the tenant's; they are not merged with them. The 1.0 form, `policies = ["opentide managed detections"]`, fails with `sysdig_policy_name` and the hint to run `opentide migrate`.

The token needs a role that reads and writes custom rules and edits runtime policies on the owning team. `opentide doctor --live` reads `GET /api/v2/policies` and checks each setup policy: it exists, is not Sysdig-managed, and carries the label's name (`sysdig_policy_renamed`, a warning).

### 9. Deploy lifecycle

Per rule and tenant, after the [deploy decisions](../specs/deployment-state.md#deploy-decisions) of deployment state:

| Status strategy | Binding | Calls |
|-----------------|---------|-------|
| `INERT` | any | none |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | preflight (policies, name); `POST` the rule; write `{id, name, policies: []}`; reconcile |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | finish a pending replacement; `GET` the rule; a different name means a replacement; else preflight (policies), no `PUT` when [unchanged](#unchanged-rules), else `PUT` with the `version` read and the write check; reconcile |
| `DISABLEMENT` | present | the update; leave every policy in recorded ∪ desired; record `policies: []`; warn for any other holder, where the rule still runs ([Disable](#disable)). A tuning is deleted and its binding removed |
| `DELETION` | present | delete: `replaces` first, then `id`; leave every holding policy, `DELETE`, remove the binding |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing`, no request |

| Vendor answer | Result |
|---------------|--------|
| `GET` rule `404`, strategy `PREVIEW`, `RELEASE`, `UNIVERSAL` | create again (`sysdig_rule_recreated`), replace the binding |
| `GET` rule `404`, `DISABLEMENT` | remove the binding (`sysdig_rule_missing`) |
| `DELETE` `404` | success |
| `GET` or `PUT` of a policy `404` during a leave | the policy was deleted in the console: counts as left |
| `DELETE` `400 still being used by policies` | `sysdig_rule_in_use`, binding kept |
| `POST` with no answer, or a `5xx` | `sysdig_create_unconfirmed`, not resent: Sysdig may have created it |
| `400` from server-side validation on a rule write | `sysdig_rule_invalid`, with Sysdig's message ([V18](#live-findings), [V21](#live-findings)) |
| `401`, `403` | `sysdig_tenant_unauthorized`; the tenant stops |
| DNS, TLS, timeout | `sysdig_tenant_unreachable`; the tenant stops |
| `429` | retried after `Retry-After`, else `X-RateLimit-Reset`, else 5 seconds, up to 3 retries, then `sysdig_rate_limited` |
| `409` on a `PUT` | a policy: read and write once more, then `sysdig_policy_write_conflict`; a rule: `sysdig_rule_write_dropped` |
| `502`, `503`, `504` or no connection on a `GET` or `DELETE` | resent on the shared retry policy; a `POST` or `PUT` is sent once |
| Any other answer | `sysdig_request_failed`, with the status and message |
| Some writes landed, a later one failed | `sysdig_deploy_partial`, listing both; the next deploy finishes |

The spec reads a refusal's `message` and matches only three texts, as substrings: `still being used by policies`, `refers to a rule that does not exist`, and `can not be created in or modified by individual updates`. A reworded message falls through to `sysdig_rule_invalid` or `sysdig_request_failed`, never to success.

#### Unchanged rules

The rule Sysdig holds is compared with the compiled body after the write check's normalisation, and an unchanged rule is sent no `PUT`. Without it every deploy would raise every rule's `version`, push policies to agents, and spend the shared 1,000-request window. The normalisation is a table of fields ([sysdig-1.1](../specs/platforms/sysdig-1.1.md#write-safety)):

| Compared | Normalisation |
|----------|---------------|
| `name`, `description` | text, trailing white space ignored |
| `tags` | a set |
| `details.append`, `details.ruleType` | as sent |
| `details.source` | absent equals `syscall`: Sysdig stores a `syscall` rule without `source` ([V15](#live-findings)), though create and update send it |
| `details.condition.condition`, `details.output` | text, trailing white space ignored |
| `details.priority` | case-insensitive (Sysdig answers upper case); `info` equals `informational` |
| `details.exceptions` | absent equals `[]`; each by `name`, `fields`, `comps`, `values` |
| `details.minimumEngineVersion` | absent equals unset |

Not compared: `id`, `version`, `origin`, `versionId`, `filename`, timestamps, `details.description`, `details.condition.components`, and any key the body leaves out. [rule-sysdig-complete-1.1.get.json](../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.get.json), the complete rule as Sysdig answers it, equals the update golden after this normalisation (a test).

#### Reconcile

With `desired` the block's `policies`, else the tenant's for the source's type, and `recorded` the ids state holds:

1. join each policy in `desired` that lacks the rule;
2. leave each policy in `recorded` that is not in `desired` (a `404` counts as left);
3. record `desired`.

`desired` is recorded whole: a policy that already held the rule by hand and becomes desired is adopted, and a later change of `policies` that drops it leaves it. A policy that holds the rule and is in neither set was joined by a person (or by 1.0): deploy leaves it and warns `sysdig_policy_unrecorded`. Moving a rule from policy 101 to 103 is one deploy: join 103, leave 101, record `[103]`.

```mermaid
sequenceDiagram
    participant D as opentide deploy
    participant S as Sysdig Secure
    participant T as deployment state
    D->>S: GET /api/v2/policies (once per tenant run)
    D->>S: GET /api/secure/rules/20482
    D->>S: PUT /api/secure/rules/20482 (version 3)
    S-->>D: 200, version 4, body as sent
    D->>S: GET /api/v2/policies/103
    D->>S: PUT /api/v2/policies/103 (ruleNames + name)
    D->>S: GET /api/v2/policies/103 (name present)
    D->>S: GET /api/v2/policies/101
    D->>S: PUT /api/v2/policies/101 (ruleNames - name)
    D->>S: GET /api/v2/policies/101 (name absent)
    D->>T: platforms.sysdig.sysdig-eu3 = {id 20482, name, policies [103]}
```

#### Disable

Sysdig has no disabled flag on a rule; a rule in no policy does not run. `DISABLEMENT` leaves every policy in recorded ∪ desired: the one case besides a delete in which deploy removes the rule from a policy state does not record (a desired policy that held it by hand). A holder in neither set keeps the rule, which still runs there, and `sysdig_policy_unrecorded` says so. Setting `rules[].enabled: false` in each holding policy is the [alternative](#alternatives) considered.

#### Replacement

A rename cannot be an update ([V3](#live-findings)). When the name read differs from the block's:

| Step | Call | State after |
|------|------|-------------|
| 1 | preflight for the new name and the desired policies | unchanged |
| 2 | `POST` the rule under the new name | `{id: new, name: new, policies: [], replaces: old, replaces_name: old name}` |
| 3 | join every desired policy and read each back | `{id: new, name: new, policies: desired, replaces: old, replaces_name: old name}` |
| 4 | only once every join of step 3 landed: retire the old rule, first leaving every policy whose `ruleNames` holds `replaces_name` | unchanged |
| 5 | `DELETE` the old rule | `{id: new, name: new, policies: desired}` (`replaces` and `replaces_name` dropped) |

**Invariant: a detection is never in zero policies.** Steps 4 and 5 run only after every join of step 3 has landed and been read back; a failed join keeps the old rule running in its policies, keeps `replaces`, and reports `sysdig_deploy_partial`. A binding that carries `replaces` makes the next deploy resume first: preflight and step 3 again (joining whatever desired policy still lacks the new rule), and only then steps 4 and 5. `replaces` is the pending marker the implementation issues leave to the spec: recording the new id only at the end would leave a live rule with no binding if the run stopped after the create. Memberships of the old rule that state did not record are not carried over; step 4 reports them with `sysdig_policy_unrecorded`.

#### Delete and prune

Sysdig refuses to delete a held rule ([V5](#live-findings)), and a hand-made membership would otherwise block `DELETION` and `--prune` forever. The spec has two procedures:

| Procedure | Steps | Used by |
|-----------|-------|---------|
| Retire one rule (an id and its name) | leave every policy whose `ruleNames` holds the name, recorded or not, Sysdig-managed or not (a `404` counts as left; a tuning skips this); then `DELETE` the id (a `404` counts as deleted) | a replacement's steps 4 and 5, for the old rule only |
| Delete the binding | retire `replaces` under `replaces_name`, when present; retire `id` under `name`; remove the binding | `DELETION`, `--prune` |

The names come from the binding, so `--prune` of an orphan needs no `GET`; a binding without them (a 1.0 binding, or `replaces` without `replaces_name`) reads the name with `GET /api/secure/rules/{id}`. Retiring `replaces` first, under its own name, means pruning the orphan of an unfinished replacement leaves no rule running. One policy list per tenant run serves every retire.

#### Write safety

| Rule | Finding |
|------|---------|
| Read a policy with `GET /api/v2/policies/{id}` just before its `PUT`, send its `version`, read it back, and check the join or leave; once more on a miss or a `409`, then `sysdig_policy_write_conflict`. A policy already as wanted is not written | [V10](#live-findings), `[ibm]` |
| Check a rule `PUT`'s answer for a higher `version` and, after the normalisation above, the rule sent; a `409` or a miss is `sysdig_rule_write_dropped` | [V2](#live-findings), `[ibm]` |
| Retry `429` on every method, `GET`, `POST`, `PUT`, and `DELETE` alike, after `Retry-After`, `X-RateLimit-Reset`, or 5 seconds, up to 3 times | [V20](#live-findings), `[tf]` |
| MAY batch agent updates: `?skipPolicyV2Msg=true` on each write, then one `forwardPolicyV2Msg` per tenant run, sent whenever a write landed, a failed run included; a failed forward is `sysdig_forward_failed` (warning), and agents pick the changes up at their next policy sync | `[tf]`; not confirmed live ([question 9](#unresolved-questions)) |
| List policies at most once per tenant run | [V6](#live-findings) |

The read-before-write narrows the lost-update window to the time between a `GET` and its `PUT`; it cannot close it, because the tenant does not check `version` on a policy, although Sysdig's reference says it answers `409` ([Drawbacks](#drawbacks)).

#### Deployment state

```json
{"id": "20482", "name": "Terminal shell in container (opentide)", "policies": [103]}
```

`id` is the rule id as a canonical decimal string, `name` the rule's name as deployed, `policies` the ids deploy recorded as desired that still hold the rule (ascending, distinct), and `replaces` and `replaces_name` the id and name of the rule a replacement is retiring. A 1.0 binding, a bare id string, reads as `{id, name: unknown, policies: unknown}`: the first reconcile treats the desired set as recorded, so it only joins, warns `sysdig_policy_unrecorded` for every other holder, and writes the object form.

#### Plan, dry run, and `--json`

A dry run sends nothing (deployment state forbids vendor calls in a dry run): it prints the rule body and the joins and leaves computed from state and the desired policies, and `replace` with both names when the binding's `name` differs from the block's. A 1.0 binding has no name, so its dry run shows `update`; and a dry run cannot see which desired policies a person already joined, so its joins are those not recorded. With a [snapshot](#10-query-validation-and-the-tenant-snapshot) it also runs the offline policy checks. `deploy --json` adds per rule and tenant `policies.join`, `policies.leave`, `policies.unrecorded`, and `replaces`. `--prune` retires orphan shards through the delete sequence above, on a `RELEASE` run as [deployment](../specs/deployment.md) requires.

#### Agent versions

| Engine | Version (EU3, 2026-12-10) | Validates |
|--------|---------------------------|-----------|
| Linux agent | 14.8.2 | `syscall` rules on create |
| Windows agent | 1.3.0 | `windows` rules |
| falcocloud | 0.1.5 | agentless sources |

The engine's catalogue targets these versions; syntax that needs a newer libsinsp is the warning `falco_newer_syntax`. `minimum_engine_version` is sent as `details.minimumEngineVersion` for Sysdig to compare with each agent; opentide does not check it.

### 10. Query validation and the tenant snapshot

| Check | Sysdig |
|-------|--------|
| `opentide validate` | The Falco condition, block macros and lists, exception fields, and output fields, offline; with a snapshot, the tenant's macros, lists, policies, and rule names |
| `opentide validate --live` | the tenant checks `sysdig_policy_missing` and `sysdig_rule_name_taken` |
| `opentide validate query --live` | `supported: false`: there is no dry run ([V19](#live-findings)) |
| `opentide query` | no |

`opentide sync sysdig [--tenant <name>] [--check]` writes `.opentide/catalogs/sysdig/<tenant>/` (`meta.json`, `policies.json`, `rules.json` with each name's `ids` and `tunings`, `macros.json`, `lists.json`), deterministic and sorted, two-space JSON, committed by the user; `--check` writes nothing and fails when the tenant has moved on. The editor completes policies by name from it, offering only types that fit the block's source, and inserts the id with `# name`. It is the source for offline policy and macro checks. Validation resolves a bare macro or list name from the block, then the snapshot, then the bundled upstream Falco set, and reports a name none defines as `falco_unknown_macro` or `falco_unknown_list`, an error with a snapshot and a warning without: with 905 macros and 385 lists on the tenant against 379 and 141 upstream ([V17](#live-findings)), the bundled set alone would warn on most of Sysdig's names. From the snapshot, validation reports `sysdig_policy_type_mismatch` and `sysdig_policy_managed` as errors, and `sysdig_policy_missing`, `sysdig_policy_renamed`, and `sysdig_rule_name_taken` as warnings, since the snapshot may be older than the tenant. The name check uses `rules.json`'s ids: a name is taken when it is held by an id that is neither a tuning nor the one bound in state, so a deployed rule does not clash with itself. Sync paces itself by the `X-Ratelimit-*` headers: reading every definition takes more calls than one window allows.

### 11. Fixtures

| Fixture | Proves | Test |
|---------|--------|------|
| [rule-sysdig-complete-1.1.yaml](../fixtures/valid/rule-sysdig-complete-1.1.yaml) | Every key; equal to [§2](#2-complete-block) | `test_platform_sysdig.RfcTests` |
| [rule-sysdig-minimal-1.1.yaml](../fixtures/valid/rule-sysdig-minimal-1.1.yaml) | The smallest block; equal to [§3](#3-minimal-block) | `RfcTests`, `GoldenTests.test_minimal_create` |
| [tenant.toml](../fixtures/platforms/sysdig/tenant.toml) | `policies` as `[[tenants.setup.policies]]` tables (sysdig-1.1 1.12); equal to [§8](#8-tenant-setup) | `GoldenTests.test_tenant_policies_are_a_flat_list`, `RfcTests` |
| [policy-103.get.json](../fixtures/platforms/sysdig/policy-103.get.json) | A policy as read (illustrative values, the tenant's keys) | `GoldenTests.test_complete_join` |
| [rule-sysdig-complete-1.1.get.json](../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.get.json) | The complete rule as Sysdig answers it; equal to the update after normalisation | `GoldenTests.test_write_check_normalises_the_answer` |
| `rule-sysdig-complete-1.1.{create,update,join}.api.json` | The three requests of [§7](#7-request), derived from the fixtures | `GoldenTests`, `RfcTests.test_requests_equal_the_goldens` |
| [rule-sysdig-minimal-1.1.create.api.json](../fixtures/platforms/sysdig/rule-sysdig-minimal-1.1.create.api.json) | The default output and tags | `GoldenTests.test_minimal_create` |
| [rule-sysdig-policy-name.yaml](../fixtures/invalid/rule-sysdig-policy-name.yaml), [-policy-id](../fixtures/invalid/rule-sysdig-policy-id.yaml), [-policies-empty](../fixtures/invalid/rule-sysdig-policies-empty.yaml), [-source-unknown](../fixtures/invalid/rule-sysdig-source-unknown.yaml), [-source-observation](../fixtures/invalid/rule-sysdig-source-observation.yaml) | One code each, named on the first line | `CheckerTests.test_invalid_fixture_codes` |
| [deployment/valid/…0010.json](../fixtures/deployment/valid/00000000-0000-4000-8003-000000000010.json), [deployment/invalid/sysdig-policy-name.json](../fixtures/deployment/invalid/sysdig-policy-name.json) | The Sysdig binding object; a policy name in it is `deployment_state_shape` | `test_deployment_state_fixtures` |
| The 1.0 fixtures and API bodies | Still valid under sysdig-1.1 | `CheckerTests.test_valid_fixtures_pass` |

`scripts/object_fixtures.py` applies the 1.1 constraints that need no parser or tenant to every Sysdig block; `scripts/test_platform_sysdig.py` also holds the source registry, the diagnostics table, and the lifecycle's statuses to the spec.

### 12. Upgrade

A block that declares `platform::sysdig::1.0` is read under 1.1's rules. The change is **breaking**. These 1.0 shapes are refused, the first four with a hint to run `opentide migrate`:

| 1.0 shape | Code |
|-----------|------|
| Block `policies` given as names | `sysdig_policy_name` |
| Tenant `policies = ["Name", …]` | `sysdig_policy_name` |
| `source: aws_cloudtrail`, or another source outside the registry | `sysdig_source_unknown`, fix-it `awscloudtrail` for the first |
| A new rule with no policy, on the block or the tenant | `sysdig_policy_required` |
| `source: observation` (1.0 accepted any source name) | `sysdig_source_managed_only` |
| `anyof`, `allof`, or `oneof` under `syscall` or `windows` | `falco_modifier_unsupported` |
| A macro or list neither the block nor Falco defines, once a snapshot is committed | `falco_unknown_macro`, `falco_unknown_list` (error; a warning without a snapshot) |

Deploy also changes for every block: membership is reconciled, a rename is a replacement, and a delete first leaves every holding policy.

`opentide migrate` moves a workspace forward once, with `--live` or a committed snapshot to resolve policy names. It never writes to the tenant:

1. Each Sysdig block's `schema` becomes `platform::sysdig::1.1`; `source: aws_cloudtrail` becomes `awscloudtrail`.
2. A tenant's `policies = ["Name", …]` becomes `[tenants.setup.policies]`, keyed by type, of `{ id, name }`. Each match goes under its own `type`, so a name that matches in several types yields one entry per type, each reported; a Sysdig-managed match is skipped and reported. Only a duplicate (two matches within one type) or an unresolved name (no match) leaves the file unchanged.
3. A block's `policies: ["Name"]` becomes integer ids with `# Name` comments, resolved by name and the policy type of the block's source on each tenant the block deploys to. Different ids on two tenants are a conflict, and no match is unresolved: either leaves the file unchanged.

Deployment state needs no migration: a 1.0 binding reads as `{id, name: unknown, policies: unknown}` ([§9](#9-deploy-lifecycle)). Offline with no snapshot, migrate rewrites the schema and the source and nothing about policies, and says why. A rule with no policy, an `observation` rule, and a modifier under `syscall` need a person.

### Implementation notes

| Repository | Work | Tracking |
|------------|------|----------|
| opentidehq/specifications | This RFC, sysdig-1.1, deployment-state 1.13, fixtures, checker | [#132](https://github.com/opentidehq/specifications/issues/132) |
| opentidehq/opentide | Model and constraints, tenant setup, source registry, preflight, reconcile, replacement, delete and prune, write safety, state binding, `sync sysdig`, `migrate` | [#3459](https://github.com/opentidehq/opentide/issues/3459), sub-issues [#3446](https://github.com/opentidehq/opentide/issues/3446) to [#3457](https://github.com/opentidehq/opentide/issues/3457) |
| opentidehq/skills | The Sysdig skill follows 1.1 | [#3458](https://github.com/opentidehq/opentide/issues/3458) |

## Drawbacks

- **Ids are opaque in YAML.** `- 103` tells a reviewer less than a name. The editor's trailing comment and the snapshot's `policies.json` mitigate it; `sysdig_policy_renamed` keeps the tenant labels honest.
- **A block's ids bind it to one tenant.** Block `policies` suit a single-tenant workspace; a block that deploys to several tenants takes its policies from each tenant's setup.
- **The lost-update window stays open.** The tenant does not reject a stale policy `version` (though Sysdig's reference documents `409`), so a console edit made between deploy's `GET` and `PUT` is overwritten. The read-back catches a lost join or leave of deploy's own, not a lost console change.
- **A replacement changes the rule id.** Alerts and exceptions in Sysdig that reference the old rule by id do not follow; hand-made memberships of the old rule are dropped and reported.
- **The snapshot can be stale.** It is committed, so it is as old as its last `sync`; offline findings that depend on it are warnings where staleness could make them wrong.

### Risks of the vendor surface

| Risk | Mitigation |
|------|------------|
| `/api/secure/rules` and `/api/v2/policies` are undocumented and may change | The findings are recorded with their date and region; the [test plan](#test-plan) re-runs them; the write check and read-back turn a silent change into a reported failure |
| The rate limit is per token and shared with other clients | `429` retries on every method; one policy list per tenant run |
| Sysdig template updates rewrite managed policies | Managed policies are never targets (`sysdig_policy_managed`) |
| The tenant and Sysdig's reference disagree on a stale `version` (`200` against `409`) | Both answers are handled |

## Alternatives

| Alternative | Why not |
|-------------|---------|
| Keep policy names, resolve them at deploy by name and type | A console rename still breaks every rule; the type still has to be known; ids are what Sysdig keys a policy by |
| Keep `platform::sysdig::1.0` and correct the spec in place, as RFC 0027 did for Datadog | A key changes type and a valid value is refused; the repository's rule for that is a new schema id and a deprecated file. Open for the specifications to settle ([question 1](#unresolved-questions)) |
| Keep 1.0's rule: never remove a rule from a policy | A moved rule keeps alerting from its old policy, and delete and prune fail forever ([V5](#live-findings)) |
| Remove the rule from every policy that is not desired | Destroys memberships people made in the console; deploy would fight the SOC's own tuning |
| Record policy names in deployment state | Names change; ids do not |
| Disable by setting `rules[].enabled: false` in each holding policy | It edits memberships a person made, and a rule that looks joined everywhere is harder to read than one in no policy |
| Rename in place with a `PUT` | Sysdig keeps the old name ([V3](#live-findings)) |
| Create and own a policy per tenant | A policy carries scope, actions, and notification channels: it is the SOC's configuration, not one detection's ([RFC 0014](0014-sysdig-falco-platform.md#policies)) |
| A tenant setting that allows joining Sysdig-managed policies | Sysdig's docs and provider agree a managed policy cannot take added rules ([V11](#live-findings)) |
| Accept `observation` and let Sysdig refuse it | Sysdig refuses every custom observation rule ([V22](#live-findings)): validation says so first |
| Leave `source` open, warn on an unknown name | `aws_cloudtrail` is accepted and never run ([V14](#live-findings)): a warning there ships a rule that does nothing |
| Write the binding only at the end of a replacement | A run that stops after the create would leave a live rule with no binding, and the next create would fail on its own name |

## Unresolved questions

1. **Should a breaking platform correction take a new schema id?** RFC 0027 kept `platform::datadog::1.0`; this RFC takes `platform::sysdig::1.1` and reads 1.0 blocks under it. *Position:* a new id, per the repository's breaking-change rule; it costs opentide nothing because deploy does not branch on a block's `schema`. The specifications should settle one rule for both platforms.
2. **Whether `name` is kept beside `id` in the tenant setup.** *Position:* kept, optional, a label only; deploy and `doctor --live` warn with `sysdig_policy_renamed` when it differs and never fail. Dropping it (comments only, as on the block) remains open if the warning proves noisy.
3. **`awscloudtrail_stateful`.** It is AWS Behavioral Analytics (`STATEFUL_SEQUENCE`, `COUNT`, `UNIQ_PERCENT` rules of `/api/policies/v3/statefulRules`), not Falco ([V16](#live-findings)). *Position:* out of scope for the block; no source joins it and it is never a target. A later RFC may add a block for stateful rules.
4. **Whether a rule `PUT` changes `details.source`.** *Position:* an update; if Sysdig keeps the old source, `sysdig_rule_write_dropped` reports it, and the fix is `DELETION` and a new deploy.
5. **Whether deleting a tuning is refused while a policy holds the tuned rule's name.** *Position:* a tuning's delete skips the leave step; a refusal is `sysdig_rule_in_use`.
6. **Whether a policy's `type` can change.** *Position:* it cannot (not observed, and the console offers no way); offline `sysdig_policy_type_mismatch` is an error.
7. **The rate-limit window's length.** *Position:* `Retry-After`, else `X-RateLimit-Reset`, else 5 seconds as the `429` says, up to 3 retries.
8. **`observation` fields.** Sysdig's observation rules use `obs.occurs[…]` and `obs.link[…]`, which no public document describes. *Position:* custom observation rules are refused (`sysdig_source_managed_only`), so the block never needs them; a tuning of an observation rule is checked without a field catalogue.
9. **Batched agent updates.** Whether `?skipPolicyV2Msg=true` plus one `forwardPolicyV2Msg` per run behaves on the tenant as in the Terraform provider, and whether agents pick up an unforwarded change at their next policy sync. *Position:* MAY, until confirmed live; when used, the forward is sent whenever a write landed, and a failed forward is the warning `sysdig_forward_failed`.
10. **A stale `version`: `200` or `409`?** The tenant answers `200` (rule dropped, policy applied); Sysdig's reference documents `409`. *Position:* both are handled; the read-back and the write check catch the `200` case.

## Test plan

- In this repository: `python -m unittest discover -s scripts -p 'test_*.py'` and `python scripts/validate.py`. `test_platform_sysdig` holds the spec's constraint, registry, and diagnostics tables, derives every golden from its fixture, and checks that this RFC's complete block, minimal block, tenant setup, and requests equal the fixtures; `test_deployment_state_fixtures` checks the binding; `test_rfc_platform_checklist` checks this RFC.
- In opentide: unit tests per code, and tests of reconcile, replacement, delete, and the write check against a recorded Sysdig double built from the live answers above.
- Live, on a tenant with a scratch `falco` policy A, a scratch `falco` policy B, and a scratch `awscloudtrail` policy:
  1. V1 to V3: create a scratch rule; `PUT` without `version`, with a stale one, and with a new name; read it back each time.
  2. V4 and V5: create a rule named like a Sysdig rule; join a scratch rule to A and `DELETE` it.
  3. V10: `PUT` policy A twice with the same `version`; read it back.
  4. V12 and V14: join a `syscall` rule to the `awscloudtrail` policy; create an `aws_cloudtrail` rule and look for it in the summaries.
  5. V20: send `GET /api/v2/policies` in a burst and read the `429`.
  6. Replacement and prune: rename a rule and stop the run after its create; deploy again and confirm the joins are re-checked before the old rule leaves; repeat, delete the YAML, and `deploy --prune` (both rules gone).
  7. End to end: deploy the complete fixture to A; change its `policies` to B and deploy (joined B, left A, state `[B]`); add it back to A by hand and deploy (`sysdig_policy_unrecorded`, A kept); rename it and deploy (replacement, old id deleted); set `DISABLEMENT` (in no recorded policy); set `DELETION` (A left, rule deleted); deploy, delete the YAML, and `deploy --prune`.
  8. V21, V22, V23: create a `windows` rule with a field typo; create an `observation` rule; read `GET /api/settings/falco/filters?eventSource=` for each source.
  9. Questions 4, 5, 9, 10: `PUT` an `aws_cloudtrail` rule with `awscloudtrail`; delete a tuning of a rule a policy holds; deploy with `skipPolicyV2Msg` and check the agents' policy version; `PUT` a rule and a policy with a stale `version` and note `200` or `409`.

## References

- [specifications#132](https://github.com/opentidehq/specifications/issues/132): the spec-change issue.
- [opentidehq/opentide#3459](https://github.com/opentidehq/opentide/issues/3459) and sub-issues #3446 to #3458: the implementation.
- [RFC 0014](0014-sysdig-falco-platform.md): the 1.0 design. [RFC 0010](0010-deployment-external-ids.md): deployment state. [RFC 0027](0027-datadog-live-tenant-corrections.md): the precedent for live corrections.
- Sysdig, [Terraform provider](https://github.com/draios/terraform-provider-sysdig): the published client of the rules and policies APIs.
- Falco, [plugins](https://github.com/falcosecurity/plugins) and [rules](https://github.com/falcosecurity/rules): event sources and the upstream macros and lists.
- Sysdig, [Falco Reference Library](https://docs.sysdig.com/en/sysdig-secure/falco-reference-library/) and [Manage threat detection rules](https://docs.sysdig.com/en/sysdig-secure/manage_threat_detection_rules/).
- IBM Cloud Workload Protection, [API reference](https://cloud.ibm.com/apidocs/workload-protection): the public copy of the Sysdig Secure rules and policies API.
