---
spec: deployment
version: "1.31"
schema_id: null
status: normative
supersedes: null
---

# Deployment lifecycle

## Summary

Defines rule deployment statuses, promotion strategy, proxy settings, and debug configuration. Shipped in bundled `deployment.toml`; clients MAY override via `.opentide/configurations/deployment.toml`.

**Proposed replacement.** [RFC 0039](../rfcs/0039-environments-and-reconciled-releases.md) (draft) proposes replacing statuses, strategies, promotion and the retirement of deleted rules with environments, a block's `release` and `active`, and deploys that reconcile the repository with recorded state ([release](release.md), draft). Until that RFC is accepted, this spec is normative as written.

## Requirements

- Every rule `status` value MUST match a configured status `name` in merged `deployment.toml`.
- The set of statuses is configuration, not specification: implementations MUST NOT assume the bundled status names exist.
- Status ordering is NOT normative. No transition graph is defined or enforced; any configured status MAY be set directly.
- Status promotion MUST respect `[promotion]` settings when `promotion.enabled` is true.
- Deprecated statuses MUST NOT be used for new rules (opentide emits warnings).
- Platform-specific `status` on configuration blocks MUST also be valid deployment statuses when set.
- For SentinelOne and CrowdStrike, update, disablement, and deletion MUST use the tenant binding in [deployment state](deployment-state.md). A `RELEASE` or `PREVIEW` action with no binding MUST first look the rule up by its marker and adopt the one match, and MUST NOT create a remote rule when the deployment-state destination is ignored. Where the binding goes follows [deployment-state](deployment-state.md#where-a-binding-is-recorded): the shard in a run that persists state, the inflight id record in a pull or merge request run, and, in a push run without `RELEASE`, nowhere but the log (a stated limitation: a later run adopts by marker and nothing retires the copy). Only a platform that does not adopt refuses a create it cannot retain (`deployment_state_unpersisted`).
- `opentide deploy` MUST NOT retire a rule whose file was deleted unless `--prune` is given on a run that includes the `RELEASE` strategy ([Retiring deleted rules](#retiring-deleted-rules)). Without it, a deploy MUST report the retirable rules and send nothing for them.
- `opentide deploy` MUST NOT delete a Sysdig base macro or list of `platforms/sysdig.toml` (its `[[macros]]` and `[[lists]]`) unless `--retire-definitions` is given ([Retiring Falco definitions](#retiring-falco-definitions)).
- `opentide deploy` MUST NOT delete a Splunk search macro unless `--retire-definitions` is given ([Retiring Splunk search macros](#retiring-splunk-search-macros)), and MUST NOT write or delete a macro that is not an entry of `platforms/splunk.toml`'s `[[macros]]` recorded in, or created into, the tenant's macros state file.
- After its writes, `opentide deploy` MUST read back each rule it wrote and report whether the tenant holds it as sent, unless `--no-verify` is given ([Deploy verification](#deploy-verification)). Verification MUST NOT write, and a rule it rejects MUST NOT be written again by the same run.
- `opentide deploy` MUST select only the rule files placed directly in the configured rules directory (`paths.objects.rule`, see [workspace layout](workspace.md)). A rule file in a subdirectory of that folder MUST NOT be deployed.

## Definition

### Status entries (`[[statuses]]`)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Status identifier (e.g. `STAGING`) |
| `description` | string | yes | Human-readable description |
| `strategy` | string | yes | Deployment strategy enum |

### Bundled statuses

| Name | Strategy | Description |
|------|----------|-------------|
| `DESIGN` | `INERT` | Under active functional design, without technical translation |
| `DEVELOPMENT` | `PREVIEW` | Under active technical implementation |
| `IMPROVING` | `PREVIEW` | Functionally qualified, undergoing refinement |
| `STAGING` | `PREVIEW` | Deployed in staging for operational testing |
| `ACCEPTANCE` | `PREVIEW` | Ready for production; analyst validates alert and playbook |
| `PRODUCTION` | `RELEASE` | Active production deployment |
| `DISABLED` | `DISABLEMENT` | Accessible but not active |
| `REMOVED` | `DELETION` | Fully deprecated, archival flag only |

### Strategy semantics

The `strategy` on a status determines what `opentide deploy` does with a rule in that status:

| Strategy | Deploy behaviour |
|----------|------------------|
| `INERT` | Rule is not deployed to any platform |
| `PREVIEW` | Rule is deployed to staging/preview targets only |
| `RELEASE` | Rule is deployed to production targets |
| `DISABLEMENT` | Any active deployment of the rule is disabled (kept but inactive) |
| `DELETION` | The rule is removed from platforms |
| `UNIVERSAL` | Rule is deployed to both staging/preview and production targets |

No bundled status uses `UNIVERSAL`; a client status MAY.

### Status changes and promotion

There is **no lifecycle state machine**. Statuses are a flat, configurable set: the only constraint enforced on a rule is that its `status` matches a configured status `name`. Any status MAY be set directly in YAML, in any order, and no transition is validated.

Promotion, when `promotion.enabled` is true, is a single jump — not a step along a progression:

| Status strategy | Effect of promotion |
|-----------------|---------------------|
| `RELEASE`, `DISABLEMENT`, `DELETION` | Non-promotable; the status is left unchanged |
| Any other strategy (e.g. `INERT`, `PREVIEW`) | Rewritten **directly** to `promotion.promotion_target` |

```mermaid
flowchart LR
  D["opentide deploy<br/>promotion.enabled = true"] --> Q{"status strategy"}
  Q -->|"RELEASE / DISABLEMENT / DELETION"| U["status unchanged"]
  Q -->|"any other strategy"| T["status := promotion_target<br/>(default PRODUCTION)"]
```

Intermediate statuses are not stepped through: a rule in the bundled `DESIGN` status promotes straight to `PRODUCTION`. Promotion rewrites the `status` values inside a rule's platform `configurations` blocks.

The bundled status names in the table above suggest an editorial workflow (design → build → stage → release → retire), but that ordering is **convention only** and applies solely to the bundled configuration. Clients that override `deployment.toml` define their own statuses, and any progression between them is enforced by their own process, not by opentide.

### Vendor-assigned rule ids

For SentinelOne and CrowdStrike, update, disablement, and deletion require the tenant binding in deployment state ([deployment-state.md](deployment-state.md)). A release or preview action with no binding on a platform that adopts looks the rule up on the tenant by its opentide marker first: one match is adopted (updated and its id recorded), none is created, several fail the rule ([deployment-state](deployment-state.md#adoption)). A pull or merge request run records the id in the inflight id record, so staging tenants take creates on every platform; a push run without `RELEASE` records it nowhere ([a stated limitation](deployment-state.md#the-run-cannot-persist-state)). `DISABLEMENT` and `DELETION` with no binding look up the same way; when nothing carries the marker they report `external_id_missing` (a warning) and write nothing.

| Strategy | Binding present | No binding |
|----------|-----------------|------------|
| `PREVIEW`, `RELEASE` | Update the remote rule | Look up by marker: adopt one match, create when none, fail on several or a failed lookup; record the id in the shard, or, in a pull or merge request run, the inflight id record (row 7). Refused with `deployment_state_ignored` when the shard directory is gitignored; `deployment_state_unpersisted` only for a platform that does not adopt, in a CI run other than a `RELEASE` run on a push (row 6) |
| `DISABLEMENT` | Update the remote rule as disabled; keep the binding | Look up by marker: disable one match and record its binding; none, `external_id_missing` (warning), no write (row 4) |
| `DELETION` | Delete the remote rule, then remove the binding; in a run that cannot persist state, a shard binding on a tenant that accepts `RELEASE` is kept and nothing is sent (`deployment_state_shard_kept`, row 3c) | Look up by marker: delete one match; none, `external_id_missing` (warning), no write (row 4). In a run that cannot persist state, on a tenant that accepts `RELEASE`, nothing is sent ([below](#in-a-run-that-cannot-persist-state)) |
| `INERT` | Not deployed | Not deployed |

A rule that carries `rule_id`, `rule_id_bundle`, or `rule_id::<tenant>` on any platform block is refused before any platform client is built (`external_id_in_rule`). Deploy continues with independent rules and exits 1 when any selected rule reported an error. The strategies themselves are unchanged. Microsoft Defender, Sentinel, Splunk, Carbon Black Cloud, and Elastic address rules without a vendor-assigned id and never use deployment state, and neither does a HarfangLab Sigma rule. A HarfangLab YARA file has a tenant-assigned id in deployment state ([harfanglab-1.0](platforms/harfanglab-1.0.md#yara-files)). Microsoft Defender's rule id is `metadata.uuid`: an update that finds no rule creates it ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md#deploy)).

### Failed runs

A run that sends exits 1 when a rule, a tenant or a platform failed. A tenant that cannot take any rule (its credentials refused, its host unreachable, its setup unusable) fails the tenant, not a rule: each of its rules that was not sent is `not_attempted`, and the result lists the tenant under `failures` with its `platform`, `tenant` and `error`, and no rule. The run's `failure.code` says why it failed:

| `failure.code` | When |
|----------------|------|
| `issues_found` | A rule failed, whatever else failed with it. A rule the tenant refuses, a `403` on its write among them, is a failed rule. |
| `authentication_failed` | No rule failed, and every tenant that failed refused its credential: an HTTP `401`, or a role the tenant refuses, as the platform's own code says it (`<platform>_tenant_unauthorized`, `sentinel_one_unauthorized`, ...). `tenant` names the first such tenant; `refused_tenants` names every one when several refused. |
| `tenant_unreachable` | No rule failed, and every tenant that failed could not be reached: a refused or dropped connection, an unknown host, a proxy, or a certificate the tenant's TLS settings do not trust, in the connector's words or the platform's own code (`<platform>_tenant_unreachable`). A tenant that answered too slowly is not one. `tenant` names the first such tenant; `unreachable_tenants` names every one when several could not be reached. |
| `command_failed` | Any other run that failed with no failed rule: a tenant that answered too slowly, an unset credential variable, a setup that cannot be used, a gateway's error, or tenants that failed for different causes. |

The code is the run's, one cause or none. `authentication_failed` and `tenant_unreachable` are the codes `opentide validate query --live` reports for the same causes; the platform specs keep their own codes for the tenant's `failures` entry and log line. The exit code is 1 for each. A refusal of the credential that comes after a write may have landed fails the rule it came on, and so is `issues_found`.

### Retiring deleted rules

A **retirable rule** is a rule that `opentide deploy` deployed earlier to a tenant, and that either no object file in the workspace holds any more (its file is gone, and no other holds its `metadata.uuid`), or whose file [no longer selects the tenant](#tenants-a-rule-file-no-longer-selects). A moved or renamed file is not retirable, nor is one moved to where deploy does not read it, such as a subfolder of the rules folder: the run warns that its rule is neither updated nor retired ([opentidehq/opentide#4728](https://github.com/opentidehq/opentide/issues/4728)). In a git checkout, nor is a rule whose file the checked-out commit holds and the work tree does not, because a sparse checkout left it out or its deletion is not committed: the run warns the same way ([opentidehq/opentide#4729](https://github.com/opentidehq/opentide/issues/4729)). When it cannot tell what such a file holds, as in a partial clone, nothing is retired. When a file that may hold a rule cannot be read, or a rule file has a mistyped `metadata.uuid`, nothing is retired and the run says which file it is. A deploy finds retirable rules only from two kinds of evidence:

1. **Orphan binding.** On a platform that keeps vendor ids in [deployment state](deployment-state.md), each `platforms.<platform>.<tenant>` entry of a shard whose rule is not in the object registry, or whose rule file no longer selects the tenant. A change-detection run reads the shards of the rules whose files its diff deleted or changed; an `--all` run reads every shard. A binding for a tenant that is no longer configured is not retired: it is kept, and the run warns.
2. **Deleted rule file.** On a platform that keeps no ids (Microsoft Defender, Sentinel, Splunk, Elastic, Carbon Black Cloud, and HarfangLab Sigma rules), a rule file deleted or changed in a change-detection run's diff, read as the diff's base commit held it. Each platform block whose status maps to `PREVIEW`, `RELEASE`, `UNIVERSAL` or `DISABLEMENT` is retirable on the configured tenants that status reaches. When `[promotion]` moves the block's status (an `INERT` one included) to a status that maps to one of those strategies, the block is also retirable on the tenants the promoted status reaches: the production run deploys the rule under it before the file on the default branch says so, so a run that failed leaves the rule on production and the file as it was ([opentidehq/opentide#4709](https://github.com/opentidehq/opentide/issues/4709)). On a tenant only the promoted status reaches, the rule may never have been deployed: an object addressed by a name is deleted there only when it carries the rule's marker ([splunk-1.0](platforms/splunk-1.0.md#deploy)), and one that is not there is already gone. A block whose status maps to `DELETION` is retirable, only with `--prune`, on every tenant it selects: the run that deleted the rule may have failed, and no other sends the delete again ([opentidehq/opentide#4719](https://github.com/opentidehq/opentide/issues/4719)). There too the rule may not be on the tenant, so only an object with its marker goes by name; without `--prune` the run does not report it, and the bulk guard does not count it. It is not retirable on Carbon Black Cloud, nor for a HarfangLab YARA file. An `INERT` block that promotion does not move is not retirable. A file deleted where deploy did not read it does not prove a deployment, so it retires nothing here and the run warns. An `--all` run cannot find these rules: there is no shard.

#### Tenants a rule file no longer selects

A rule whose file is still in the workspace is retirable on a tenant it was deployed to when no file that holds the rule selects that tenant any more: the platform's block was removed, the tenant was dropped from the block's `tenants`, `tenants` now lists others, or `tenants` was removed and the tenant is `manual` ([opentidehq/opentide#4719](https://github.com/opentidehq/opentide/issues/4719)). The evidence is the same: an orphan binding, or the file as the diff's base held it, compared with the present files that hold its `metadata.uuid`.

- A change of `status` alone MUST NOT retire a rule.
- A tenant that became `manual` in the configuration, and that the rule's file did not name, is not dropped by the file and is not retired.
- A rule MUST NOT be retired on a tenant whose backend is, or may be, that of a tenant the file still selects ([tenants of one backend](deployment-state.md#tenants-of-one-backend)): the delete would reach the rule there. Where the setups do not tell the two apart, the run warns.
- A file with no `configurations`, and a block or a `tenants` that does not have its documented shape, do not say that a tenant was dropped. An empty `configurations` mapping does.

Its rows carry `deselected: true` beside `retired: true`, in `retirable` as well, and everything below applies to them.

**Without `--prune`** (every strategy, dry run or not): nothing is sent and deployment state is unchanged. The run adds a warning naming the retirable rules and, in `--json`, a top-level `retirable` array with one entry per rule and tenant (`platform`, `tenant`, `uuid`, `name`, `status`, `action: "delete"`, and `unsupported` with a reason where the platform cannot retire it). The exit code is unchanged.

**With `--prune`:** the run MUST include the `RELEASE` strategy and MUST NOT be narrowed with `--uuid` or `--file`; otherwise it is a usage error (exit 2). A dry run shows the retirements as plan rows and sends nothing. Otherwise, after each platform's own rules, each tenant is opened as for a deploy (a tenant that cannot be opened leaves its retirements `not_attempted`), and each retirable rule is deleted:

| Platform | Retirement |
|----------|------------|
| Platforms that keep ids | Delete of the id the binding records; on success the binding is removed as for `DELETION` |
| Microsoft Defender | Delete of the detection rule whose id is `opentide-` and the UUID ([rule id](platforms/microsoft-defender-1.0.md#rule-id)) |
| Sentinel | Delete of the analytics rule named by the UUID |
| Elastic | Delete of the detection rule whose `rule_id` is the UUID |
| HarfangLab | A Sigma rule: delete of the UUID at the `SigmaRule` endpoint. A YARA file with an orphan binding: the first row. A YARA file whose deleted rule file has no binding: looked up by its marker and deleted when found ([harfanglab-1.0](platforms/harfanglab-1.0.md#yara-files)); never `skipped` as already gone while nothing proves it |
| Splunk | 1.0: delete of the saved search named after the deleted file's `name`, then of every saved search of the app whose description ends `opentide rule <uuid>`. 2.0: delete of every saved search the UUID lookup finds ([splunk-2.0](platforms/splunk-2.0.md#finding-the-saved-search)). The deleted file's block says which |
| Carbon Black Cloud | Not supported: the row is `skipped`; the report is removed from the watchlist by hand |

A delete the tenant answers with HTTP 404, where the connector reports the status, is `skipped` ("already gone from the tenant") and its binding is forgotten. A rule deleted from the diff on a platform that keeps ids, with no binding for that platform, is neither sent nor reported (the binding is the only proof; this is not `external_id_missing`). A HarfangLab YARA file is the exception, whatever status its deleted block had, `DISABLEMENT` included: with no binding it is looked up by its marker, and the one file found is deleted by its id; nothing is created or disabled, and no file found is `external_id_missing`, never already gone. With a binding it is deleted by the recorded id, and a 404 there forgets the binding only once the file is [proven gone](platforms/harfanglab-1.0.md#yara-files). On a tenant with no YARA source no `DELETE` is sent, by either route: the retirement fails and any binding is kept.

**A copy another open change staged is left** ([opentidehq/opentide#4794](https://github.com/opentidehq/opentide/issues/4794)). On a platform that keeps no ids, a deleted rule file may still be deployed to a staging tenant by a pull or merge request that is open. The delete of a retirement by a deleted rule file MUST NOT be sent while the rule's [inflight id record](deployment-state.md#inflight-id-record) binds it on that tenant for an open change (one not marked `merged`) other than the run's own; the run warns, naming the change, and `retire-staging` deletes the copy once no open change lists it. On a tenant that accepts `RELEASE` this holds only when the record binds the very address the delete names: another address there is production's, and it is deleted. The delete then leaves the address the record binds for such a change, on that tenant or on a tenant of the same [backend](deployment-state.md#tenants-of-one-backend) that does not accept `RELEASE`: on Splunk, where a delete also removes the rule's saved searches under earlier names, it keeps that one with a warning that names the change. When the record does not read, the retirement on a tenant that does not accept `RELEASE` fails and deletes nothing; on one that does, the delete is sent, since the rule left the default branch.

#### A rule another workspace of the repository holds

A repository MAY hold several [workspaces](workspace.md), each with its own files and deployment state, and two of them MAY deploy to one tenant ([opentidehq/opentide#5410](https://github.com/opentidehq/opentide/issues/5410)). A rule that left one workspace may be live for another: it moved there, in this diff or in an earlier one, or both hold a copy. Before the run sends the delete of a retirement, it MUST read the other workspaces that the checked-out commit holds, and MUST NOT send it when one of them:

- holds the rule's `metadata.uuid`, with a block that selects a tenant whose backend is, or may be, that of the retirement's tenant ([tenants of one backend](deployment-state.md#tenants-of-one-backend)). The setups are compared, never the tenants' names, each under its own workspace's configuration; or
- may do so and it cannot be told: an object file there does not load, its configuration does not load, or its configuration files are in the commit and not in the work tree.

The run warns, naming the other workspace and, where it is known, its tenant. Nothing is forgotten: the binding stays, and the exit code is unchanged. A workspace that provably deploys only to other backends keeps nothing. When the commit cannot be read, nothing is retired and the run warns.

A binding that only this change's [inflight id record](deployment-state.md#inflight-id-record) holds is the change's own copy, so a file of the rule in another workspace does not keep it. Its id may still be the other workspace's: a run that finds a rule by its marker adopts the one that is there ([opentidehq/opentide#6097](https://github.com/opentidehq/opentide/issues/6097)). The delete MUST NOT be sent when the other workspace's shard binds that id on a tenant whose backend is, or may be, the same, whether or not that workspace still holds the file, or when that shard does not read. A HarfangLab Sigma rule's id is its UUID, which no shard holds: there the first rule above applies to a record binding too, and the other workspace's rules are also read at the target branch's tip.

**Falco definitions and Splunk search macros** ([opentidehq/opentide#6106](https://github.com/opentidehq/opentide/issues/6106)). A full run MUST NOT delete an append, or retire a base or a macro, that the state file of another workspace names, by its id (Sysdig) or its app, name and argument count (Splunk), on a tenant whose backend is, or may be, the same. It keeps it, with its state entry, and warns with `deployment_state_shard_kept`. It keeps it too when the other workspace's configuration or state file does not read. A Splunk tenant's `setup.app` does not tell two backends apart here, since a macro names its own app.

#### In a run that cannot persist state

A run that cannot persist state (a pull or merge request run, [deployment-state](deployment-state.md#deploy-decisions)) MUST NOT delete, on a tenant that accepts `RELEASE`, what production may own ([opentidehq/opentide#4582](https://github.com/opentidehq/opentide/issues/4582)). A tenant whose backend another tenant that accepts `RELEASE` shares counts as one ([tenants of one backend](deployment-state.md#tenants-of-one-backend)): below, a tenant that accepts `RELEASE` is either, and a `PREVIEW`-only tenant is one that shares its backend with none. Row 3c already keeps a shard binding; the same holds for every other address of the rule there:

- **`--prune`**: a retirable rule's delete is not sent on such a tenant, whatever the address: an id the shard binds, a derived address (Microsoft Defender, Sentinel, Splunk, Elastic, and HarfangLab Sigma rules, by the rule's UUID or name), or a HarfangLab YARA file found by its marker with no binding.
- **A `DELETION` status**: a derived address on such a tenant is not deleted, and on a platform that assigns ids, a rule with no binding is not looked up by marker for deletion.
- **A rename's cleanup** (Splunk, which deletes the saved searches of a rule's earlier names after writing the new one): no earlier name is deleted on such a tenant ([opentidehq/opentide#4587](https://github.com/opentidehq/opentide/issues/4587), [splunk-1.0](platforms/splunk-1.0.md#pull-request-staging)). On a `PREVIEW`-only tenant the run deletes only the earlier name the record binds for this change and no other open one; the platform spec says how.

Each such delete is reported `skipped` with `deployment_state_shard_kept` (warning), whose meaning is the same everywhere: a run that cannot persist state leaves this delete to the production run, which sends it after the merge. When no binding names the rule, the message names the rule's address instead of a bound id. Nothing is forgotten, no binding or record entry is removed, and the run's exit code is unchanged. A dry run plans the same rows, marked kept.

The exception is the change's own copy: a binding only this change's inflight id record holds, by an id the vendor assigned, is deleted as in a run that persists state, unless no shard binds the rule on a production tenant of the backend and the target branch's tip deploys it there or cannot be read. Then the id may be production's, adopted by its marker before production wrote its shard ([row 3c](deployment-state.md#deploy-decisions)). A record binding by a derived address on such a tenant is kept like any derived address, since production deploys the same address; `retire-staging` takes it later under its [`RELEASE`-tenant guard](deployment-state.md#the-release-tenant-guard). A `PREVIEW`-only tenant, whose record is its state, and a run that persists state are unchanged. The generated `deploy_staging` job runs `--strategy PREVIEW`, so it selects neither `--prune` nor a `DELETION` status; this rule covers a pull or merge request job configured with other strategies. Disabling is not restricted here, except on a platform that has no disabled state and deletes instead (Carbon Black Cloud), where it is a delete: like an update, it is undone by production's next deploy of the rule, as the [both-strategies limitation](deployment-state.md#the-release-tenant-guard) states for content.

A retirement is a `delete` row of the deploy result marked `retired`. A failed retirement fails the run (exit 1, `issues_found`); a skipped one does not. A run whose only work is retirements has completed.

Nothing is retired, and the run warns, when any object file fails to load, when an `--all` run reads no rule, or when the diff's deletions cannot be read. A shallow checkout or a missing diff base fails the run as before; a push that created its branch has no deletions.

### Retiring Falco definitions

The organisation's Falco macros and lists for Sysdig are the `[[macros]]` and `[[lists]]` entries of `.opentide/configurations/platforms/sysdig.toml`, each on the tenants it names ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md)). They carry no status, and promotion does not apply. A full run (one that includes `RELEASE` and is not narrowed with `--uuid` or `--file`) brings each tenant it opens to the file; a narrowed run writes only the entries its selected rules name, transitively, and deletes or retires nothing ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#lifecycle)). When an entry leaves the file for a tenant (it is removed, set `enabled = false`, or loses the tenant), a full run acts on the entry the tenant's state file records:

| Entry | After the tenant's rules |
|-------|--------------------------|
| An append | Deleted; the state entry is removed |
| A base | Retirable: reported with a warning and its known referrers, and kept on the tenant and in state. Retiring it removes the state entries of its appends too, as Sysdig deletes them with it |

Sysdig deletes a list that a macro names inside a value list, with its appends, and the tenant's rule conditions cannot be read in bulk, so a base is never deleted as a side effect.

**`--retire-definitions`** deletes the run's retirable bases, after everything else on the tenant, each only when the checks of [sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#retiring-a-base) hold (no failed rule on the tenant, a committed snapshot, and no reference by a workspace rule, by an entry of the file, by the snapshot's macros, or by an append someone else made). As `--prune`, it MUST be given on a run that includes the `RELEASE` strategy and is not narrowed with `--uuid` or `--file`, since the reference check reads the whole workspace; otherwise it is a usage error (exit 2). A dry run shows each base as a `retire` row and sends nothing. A base retired, or an append deleted, is a `delete` row of the deploy result.

### Retiring Splunk search macros

The organisation's Splunk search macros are the `[[macros]]` entries of `.opentide/configurations/platforms/splunk.toml`, each on the tenants it names ([splunk-macros-1.0](platforms/splunk-macros-1.0.md)). Like Falco definitions, they carry no status and promotion does not apply. A full run (one that includes `RELEASE` and is not narrowed with `--uuid` or `--file`) creates or updates every enabled entry on each Splunk tenant it opens, before the saved searches; a narrowed run writes only the macros its selected rules call, transitively, and retires nothing ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#lifecycle)). When an entry leaves the file for a tenant (it is removed, set `enabled = false`, loses the tenant, or changes its name, argument count or app), a full run reports the macro the tenant's state file records as retirable (`splunk_macro_retirable`, a warning, with its known callers), and keeps it on the tenant and in state. Splunk does not refuse to delete a macro that a saved search calls, and opentide cannot see every caller, so a macro is never deleted as a side effect.

**`--retire-definitions`** also deletes the run's retirable Splunk macros, after the tenant's saved searches, each only when the checks of [splunk-macros-1.0](platforms/splunk-macros-1.0.md#retiring-a-macro) hold: no failed or held-back saved search on the tenant, a committed snapshot, a removable stanza, and no caller among the workspace's rules, the file's entries, the snapshot's macros, and the tenant's saved searches and macros read live just before the delete. The flag's conditions are those of [Retiring Falco definitions](#retiring-falco-definitions): a run that includes `RELEASE` and is not narrowed, otherwise a usage error (exit 2). A dry run shows each macro as a `retire` row and sends nothing; a macro retired is a `delete` row of the deploy result.

### Deploy verification

A `2xx` is not proof that a tenant holds what it was sent. After the last write of a run, `opentide deploy` reads back every rule it wrote, by its remote id, with the platform's [drift read-back](drift.md), and holds what the tenant answers to the body the dry run compiles for the rule and tenant with the platform's [unchanged check](drift.md#the-unchanged-check) ([RFC 0034](../rfcs/0034-deploy-verification.md)). It is on by default; `--no-verify` turns it off, and a dry run never verifies.

**What is read.** Each result row with status `deployed` whose action is `create`, `update`, `upsert`, `disable` or `delete` (`--prune` retirements included). A rule that is `unchanged`, skipped, failed or not attempted is not read, nor are Falco definitions and Splunk search macros, which their own specs verify. A written rule is read by the id its shard binds or, where the shard binds none and the run cannot persist state, by the one its [inflight id record](deployment-state.md#inflight-id-record) binds; a delete is verified absent, read by the id deployment state held before the run. Another copy of the rule that the run left on the tenant on purpose, and reported (`deployment_state_shard_kept`, `splunk_renamed_search_kept`), is not counted: it does not make the delete `lingering`. A platform's request budget and once-per-tenant listings apply as in drift.

**Consistency window.** Only a rejected read (the tenant holds other values, does not hold the rule, or still holds a deleted one) is read again; an accepted read and a failed read are final. The rules still rejected are read again together, 1, 2, 4, 8 and 15 s after the first reads, so a run waits at most one window however many rules are rejected. The window is 30 s on every platform:

| Platform | Window |
|---|---|
| Every built-in platform, and a plugin | 30 s |

No vendor documents a read-after-write guarantee that holds across its deployments (search-head clusters, saved-object search, replicated directories), and a window costs time only when a read is already rejected. A platform spec MAY set another value, with evidence.

**Never a second write.** A rule still rejected when the window ends is reported, never written again in the same run: a vendor that accepted a write and kept something else answers an identical second write the same way, a second write would hide the defect, a false rejection (opentide misreading the vendor's answer) would cause writes for nothing, and on a platform that creates without a caller's id a second create can duplicate the rule.

**Verdicts.** Each rule read gets one, in its `--json` row:

| `verification` | `verified` | Meaning |
|---|---|---|
| `verified` | `true` | The tenant holds the rule as sent (a deleted rule is gone). |
| `unverified` | `false` | Rejected when the window ended. `differences` lists the fields, redacted as drift redacts them (no `secrets` paths, values cut at 240 characters, tenant identifiers masked); `verify_reason` is `missing`, `lingering` or `no_field_identified` when none is named. Warning `deploy_unverified`. |
| `unreadable` | `null` | The read failed, or was interrupted; `verify_reason` says why, masked. Never counted as verified. Warning `verify_unreadable`. |
| `unsupported` | `null` | The platform has no read-back (a plugin's). Never `verified`. Warning `verify_unsupported`. |

A row that was not read has `verified: null` and none of the other keys. The `summary` carries `verification: {verified, unverified, unreadable, unsupported}` when at least one rule was read.

**Exit codes.** A verification warning MUST NOT by itself change the run's exit code: a difference after a write may be opentide reading the vendor's answer wrongly, not a failed deploy. `--strict` makes `deploy_unverified` and `verify_unreadable` errors: a run that would otherwise pass exits 1 with `failure.code` `deploy_unverified`, or `verify_unreadable` when no rule was rejected. A run that failed already keeps its own code. `verify_unsupported` never fails a run.

A narrowed deploy that [drift fix](drift.md#toward-the-tenant) makes is not verified; the next drift run is its check.

### Narrowed deploys

A deploy MAY be narrowed to chosen objects with `--uuid` and `--file` for rules. [Drift fix](drift.md#toward-the-tenant) narrows a deploy to exactly the objects it fixes on one tenant:

- a rule, by its uuid;
- a Falco definition entry, by its key on the tenant, (kind, name, append) ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#lifecycle));
- a rule's policy membership on one tenant, which reconcile joins and leaves ([sysdig-1.1](platforms/sysdig-1.1.md#reconcile)).
- a Splunk search macro, by its key on the tenant, (app, name, arity) ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#lifecycle)).

A narrowed deploy MUST apply everything a deploy applies (preflight, the write check, `max_changed_rules`, the order of definitions around rules, the lookup by marker before a create, and the refusal to create in a run that cannot keep its id on a platform that does not adopt) and MUST NOT delete a definition. The flag or interface that selects a definition entry is not specified here.

### Exclusions

Deploy compiles into each rule the [exclusions](exclusions.md) that apply to its tenant on the run's date, after the tenant's [modifiers](modifiers.md). It MUST read the date once, in UTC, at the start of the run.

- **Selection.** A run that selects rules by change MUST also select, on the tenants concerned, each rule whose applicable exclusions changed because `exclusions.toml` did ([exclusions](exclusions.md#applying-at-deploy)). They count toward `max_changed_rules`.
- **Failure.** An applicable exclusion that cannot be compiled fails the rule on that tenant before any HTTP call. It is never left out.
- **Output.** The plan, the dry run and `--json` rows carry `exclusions: [{name, source, mode, status, expires, reason, owner}]` per rule and tenant.
- **Record.** A run that persists state records what it applied ([exclusions](exclusions.md#the-record)).
- **Re-arm.** `opentide exclusions hygiene --rearm` is a narrowed deploy of the (rule, tenant) pairs whose record is out of date, in the `RELEASE` strategy, without promotion. It makes no create: a rule with no binding on a platform that assigns ids, or that the tenant no longer holds, is left and reported.

### `[promotion]`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | boolean | `true` | Whether status promotion is allowed |
| `promotion_target` | string | `PRODUCTION` | Default target status for promotion |

### `[proxy]`

| Field | Description |
|-------|-------------|
| `proxy_user` | Optional; use with `proxy_password` for auth |
| `proxy_password` | Optional proxy password (env var substitution supported) |
| `proxy_host` | Proxy hostname |
| `proxy_port` | Proxy port |

When both `proxy_user` and `proxy_password` are present, authenticated proxy is used; otherwise host:port only.

### `[debug]`

| Field | Type | Description |
|-------|------|-------------|
| `mdr_test_uuids` | list[string] | UUIDs of rules usable for debugging |
| `proxy_enabled` | boolean | Enable proxy in debug mode |
| `ssl_enabled` | boolean | Enable SSL in debug mode |

### Top-level

| Field | Default | Description |
|-------|---------|-------------|
| `default_responders` | `""` | Default responder team when not set on rule |

## Relationships

- [rule-1.0.md](objects/rule-1.0.md) — `status` field on rules and platform blocks
- [configuration.md](configuration.md) — override mechanism
- [platforms/index.md](platforms/index.md) — per-platform deployment
- [deployment-state.md](deployment-state.md) — vendor-assigned rule ids, deploy decisions, and the production write-back
- [metaschema-keywords.md](metaschema-keywords.md) — `tide.config.statuses` keyword
- [release.md](release.md) — draft replacement of statuses, strategies and promotion ([RFC 0039](../rfcs/0039-environments-and-reconciled-releases.md))
- [drift.md](drift.md) — the verdict is the platform's unchanged check, whether the tenant holds what the repository defines; a deploy that skips unchanged writes uses the same function; fix narrows a deploy

## Defaults & overrides

Bundled `deployment.toml` ships in opentide. Override via `.opentide/configurations/deployment.toml`. Deep merge applies.

## Examples

Default rule status in fixtures: `STAGING` — see [fixtures/valid/rule-1.0.yaml](../fixtures/valid/rule-1.0.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.9 | 2026-12-13 | [Narrowed deploys](#narrowed-deploys): a deploy narrowed to the objects a drift fix names, beside `--uuid` and `--file`: a Falco definition entry by its key, a rule's policy membership on one tenant ([drift](drift.md), [RFC 0024](../rfcs/0024-drift-detection.md)). Additive. |
| 1.10 | 2026-12-13 | Relationships: drift's verdict is the platform's unchanged check, whether the tenant holds what the repository defines ([drift](drift.md) 1.3); a deploy that skips unchanged writes skips exactly when that check accepts. |
| 1.11 | 2026-12-17 | [Retiring Splunk search macros](#retiring-splunk-search-macros): the `[[macros]]` of `platforms/splunk.toml` deploy before the saved searches; one that leaves the file is retirable and deleted only on `--retire-definitions`, which now covers Splunk macros, under the retire checks of [splunk-macros-1.0](platforms/splunk-macros-1.0.md#retiring-a-macro). [Narrowed deploys](#narrowed-deploys): a Splunk macro by its key (app, name, arity) ([RFC 0033](../rfcs/0033-splunk-search-macros.md)). Additive. |
| 1.12 | 2026-12-18 | [Failed runs](#failed-runs): the run's `failure.code` when no rule failed is `authentication_failed` when every tenant that failed refused its credential (`tenant`, `refused_tenants`), as `validate query --live` and `doctor` report it, and `command_failed` otherwise; it was `command_failed` for both. A failed rule is `issues_found`. Documents what opentide does ([opentide#4014](https://github.com/opentidehq/opentide/issues/4014)). |
| 1.13 | 2026-12-18 | [Failed runs](#failed-runs): the run's `failure.code` when no rule failed is `tenant_unreachable` when every tenant that failed could not be reached, an untrusted certificate included (`tenant`, `unreachable_tenants`), as `validate query --live` reports it; it was `command_failed`. Documents what opentide does ([opentide#4014](https://github.com/opentidehq/opentide/issues/4014)). |
| 1.14 | 2026-12-18 | [Deploy verification](#deploy-verification): after its writes, a deploy reads back each rule it wrote with the platform's drift read-back and unchanged check, on by default (`--no-verify`). Rejected reads are re-read for a 30 s window; a rejected rule is never written again; `deploy_unverified` and `verify_unreadable` are warnings that `--strict` makes errors; `verify_unsupported` never fails. `--json` rows gain `verified`, `verification`, `differences`, `verify_reason`; the summary `verification` ([RFC 0034](../rfcs/0034-deploy-verification.md), [opentide#4039](https://github.com/opentidehq/opentide/issues/4039)). |
| 1.0 | 2026-06-25 | Initial spec from opentide `deployment.toml` |
| 1.1 | 2026-10-16 | Vendor-assigned rule ids: update, disablement, and deletion on Defender for Endpoint, SentinelOne, and CrowdStrike use the binding in [deployment state](deployment-state.md); creates require a destination that is not ignored and a run that can persist state; `external_id_missing` is a warning ([RFC 0010](../rfcs/0010-deployment-external-ids.md)). |
| 1.2 | 2026-10-19 | `opentide deploy` selects only rule files placed directly in the configured rules directory; a rule file in a subfolder is not deployed ([specifications#16](https://github.com/opentidehq/specifications/pull/16)). |
| 1.6 | 2026-12-01 | A deleted `microsoft_defender` rule is retired by its [rule id](platforms/microsoft-defender-1.0.md#rule-id), `opentide-` and the uuid, as Graph refuses an id that begins with a digit ([opentide#1886](https://github.com/opentidehq/opentide/issues/1886)). |
| 1.5 | 2026-11-25 | Microsoft Defender for Endpoint (`defender_for_endpoint`) is removed. Its replacement, [`microsoft_defender`](platforms/microsoft-defender-1.0.md), addresses the Defender rule by `metadata.uuid`, needs no binding, and is retired by uuid when its rule file is deleted ([RFC 0021](../rfcs/0021-defender-graph-beta-detection-rules.md)). |
| 1.4 | 2026-11-24 | [Retiring deleted rules](#retiring-deleted-rules): a deploy reports rules whose file was deleted (`retirable`) and, with `--prune` on a `RELEASE` run, deletes them from the tenants they reached (opentide#1713, opentide#1849). Additive: without `--prune` nothing is sent. |
| 1.3 | 2026-10-20 | `UNIVERSAL` joins the strategy table. opentide already accepts it for a status `strategy`; the spec did not list it. Additive. The `deployment_state_unpersisted` condition names a run by its strategies, not a deployment plan. |
| 1.7 | 2026-12-11 | [Retiring Falco definitions](#retiring-falco-definitions): an append of `platforms/sysdig-falco.toml` that leaves the file for a tenant is deleted after the rules; a base is only reported retirable, and deleted on `deploy --retire-definitions`, which needs a `RELEASE` run that is not narrowed. Only a full run (with `RELEASE`, not narrowed) deletes or retires; a narrowed run writes only the entries its selected rules name, transitively. Retiring a base drops its appends' state entries. Entries carry no status and are not promoted ([RFC 0029](../rfcs/0029-falco-definitions.md); opentidehq/opentide#3457). Additive: nothing changes for rules. |
| 1.8 | 2026-12-12 | The Sysdig Falco macros and lists are the `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` (sysdig-1.1 1.16, sysdig-falco-1.0 draft rev. 3); retiring them is unchanged. |
| 1.15 | 2026-12-21 | Creates on a platform that keeps vendor ids look the rule up by its opentide marker first and adopt a match, in every run; pull or merge request runs keep ids in the inflight id record, so staging tenants take creates on every platform ([deployment-state](deployment-state.md#adoption) 1.21, [RFC 0041](../rfcs/0041-pull-request-staging.md), opentidehq/opentide#4228). |
| 1.16 | 2026-12-22 | HarfangLab YARA files keep their tenant-assigned id in deployment state: retired by that id, or, with no binding, by the marker lookup ([harfanglab-1.0](platforms/harfanglab-1.0.md#yara-files) 1.18, [RFC 0042](../rfcs/0042-harfanglab-sources-and-yara-ids.md)); a Sigma rule is retired by its uuid. |
| 1.17 | 2026-12-23 | Summary and Relationships: point to the draft [release](release.md) spec of [RFC 0039](../rfcs/0039-environments-and-reconciled-releases.md), which proposes replacing statuses, strategies and promotion. No change to the requirements. |
| 1.18 | 2026-12-23 | Retiring a deleted rule with a `platform::splunk::2.0` block finds its saved searches by UUID ([splunk-2.0](platforms/splunk-2.0.md), [RFC 0030](../rfcs/0030-splunk-2.0-saved-searches.md)). |
| 1.19 | 2026-12-23 | [Exclusions](#exclusions): compiled per tenant on the run's date, selected when `exclusions.toml` changes, shown in the plan, recorded; the hygiene job's re-arm is a narrowed deploy ([exclusions](exclusions.md) 1.0, [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.20 | 2026-12-23 | Erratum, [in a run that cannot persist state](#in-a-run-that-cannot-persist-state) ([opentidehq/opentide#4582](https://github.com/opentidehq/opentide/issues/4582)): on a tenant that accepts `RELEASE`, such a run sends no `--prune` delete whatever the address (shard id, derived address, a HarfangLab YARA file found by marker), and a `DELETION` status deletes no derived address and looks up no unbound rule by marker; each is `skipped` with `deployment_state_shard_kept`, left to the production run. A binding only this change's record holds by a vendor id is still deleted. |
| 1.21 | 2026-12-23 | Erratum, [in a run that cannot persist state](#in-a-run-that-cannot-persist-state) ([opentidehq/opentide#4587](https://github.com/opentidehq/opentide/issues/4587)): a Splunk rename's cleanup deletes no earlier name on a tenant that accepts `RELEASE`, reported `deployment_state_shard_kept`; on a `PREVIEW`-only tenant it deletes only the earlier name this change alone holds in its record ([splunk-1.0](platforms/splunk-1.0.md#pull-request-staging) 1.10). |
| 1.22 | 2026-12-23 | Erratum, [deploy verification](#deploy-verification) ([opentidehq/opentide#4594](https://github.com/opentidehq/opentide/issues/4594)): a copy of a deleted rule that the run left on purpose and reported does not make the delete `lingering`. Such a run waited out the window and warned `deploy_unverified`. |
| 1.23 | 2026-12-23 | Erratum, [in a run that cannot persist state](#in-a-run-that-cannot-persist-state) ([opentidehq/opentide#4606](https://github.com/opentidehq/opentide/issues/4606)): what such a run keeps on a tenant that accepts `RELEASE` it keeps on every tenant of the same backend ([deployment-state](deployment-state.md#tenants-of-one-backend) 1.45). |
| 1.24 | 2026-12-24 | Erratum, [deploy verification](#deploy-verification) ([opentidehq/opentide#4647](https://github.com/opentidehq/opentide/issues/4647)): a pull or merge request run reads a rule back by the id its inflight id record binds. Reading the shard alone, it reported every new rule of a platform that keeps ids `unreadable`. |
| 1.25 | 2026-12-24 | Erratum, [in a run that cannot persist state](#in-a-run-that-cannot-persist-state) ([opentidehq/opentide#4694](https://github.com/opentidehq/opentide/issues/4694)): on a `PREVIEW`-only tenant a merged change does not hold a later change's Splunk rename back ([splunk-1.0](platforms/splunk-1.0.md#pull-request-staging) 1.13). |
| 1.26 | 2026-12-24 | Erratum, [retiring deleted rules](#retiring-deleted-rules) ([opentidehq/opentide#4709](https://github.com/opentidehq/opentide/issues/4709)): on a platform that keeps no ids a deleted rule is also retired on the tenants its promoted status reaches, an `INERT` rule's included. Before, one whose production run had failed stayed enabled on production. |
| 1.27 | 2026-12-24 | Erratum, [retiring deleted rules](#retiring-deleted-rules) ([opentidehq/opentide#4719](https://github.com/opentidehq/opentide/issues/4719), [opentidehq/opentide#4728](https://github.com/opentidehq/opentide/issues/4728)): `--prune` also retires a rule on the [tenants its file no longer selects](#tenants-a-rule-file-no-longer-selects), and sends the delete of a deleted file's `DELETION` block again. Before, such a rule stayed enabled. A rule file moved to where deploy does not read it is not a deleted one, nor is one a sparse checkout leaves out ([opentidehq/opentide#4729](https://github.com/opentidehq/opentide/issues/4729)). `deselected` joins the rows. |
| 1.28 | 2026-12-24 | Erratum, [retiring deleted rules](#retiring-deleted-rules) ([opentidehq/opentide#4729](https://github.com/opentidehq/opentide/issues/4729)): a rule file is deleted once the checked-out commit no longer holds it. A rule that a sparse checkout left out, or whose file's deletion was not committed, was deleted from its tenants. |
| 1.29 | 2026-12-24 | Errata, [in a run that cannot persist state](#in-a-run-that-cannot-persist-state) ([opentidehq/opentide#4763](https://github.com/opentidehq/opentide/issues/4763)): a rule that only this change's record binds is kept while production's shard may be missing. ([opentidehq/opentide#4749](https://github.com/opentidehq/opentide/issues/4749)): a disable the platform makes by deleting (Carbon Black Cloud) is a delete here. As in deployment-state 1.51. |
| 1.30 | 2026-12-24 | Erratum, [retiring deleted rules](#retiring-deleted-rules) ([opentidehq/opentide#4794](https://github.com/opentidehq/opentide/issues/4794)): deleting a rule's file no longer deletes the staging copy that another open pull request holds. |
| 1.31 | 2027-01-01 | Errata, [a rule another workspace of the repository holds](#a-rule-another-workspace-of-the-repository-holds) ([opentidehq/opentide#5410](https://github.com/opentidehq/opentide/issues/5410), [opentidehq/opentide#6097](https://github.com/opentidehq/opentide/issues/6097)): `--prune` does not retire a rule that another workspace of the repository deploys to the same backend, nor an id that its shard binds there; nor a Falco definition or Splunk search macro that its state file names there ([opentidehq/opentide#6106](https://github.com/opentidehq/opentide/issues/6106)). It deleted them while they were in use. As in deployment-state 1.61. |
