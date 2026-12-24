---
spec: deployment-state
version: "1.50"
schema_id: deployment.state::1.0
status: normative
supersedes: null
---

# Deployment state

## Summary

SentinelOne, CrowdStrike, Sysdig Secure, Bitdefender GravityZone, Graylog, Exabeam, Google Security Operations, and Datadog Cloud SIEM give every rule opentide creates an id of their own, and so does HarfangLab for a YARA file (not for a Sigma rule). The next deploy has to update, disable, or delete the remote rule by that id, and the id is per tenant. opentide keeps it in one committed JSON file per rule, `.opentide/states/deployment/<uuid>.json` (`deployment.state::1.0`). It never stores it on the rule.

A platform block that still carries `rule_id`, `rule_id_bundle`, or `rule_id::<tenant>` is invalid, and deploy refuses the rule. `opentide deploy migrate-state` moves the ids of an existing catalogue into shards once. Losing a shard, or never committing it, loses the only handle on the remote rule: the next deploy creates a second live rule beside the first. Every requirement below exists to prevent that.

Every platform deploys to a staging tenant from a pull or merge request: create, update, disable, and delete. A pull-request run cannot commit a shard, so a rule with no binding is first looked up on the tenant by its opentide marker and adopted when found ([Adoption](#adoption)), and the ids a pull-request run gets are kept in the [inflight id record](#inflight-id-record), `.opentide/inflight/deployment/<uuid>.json`, which the staging job publishes. The shard is the state of the tenants production deploys; the record is the state of the tenants only `PREVIEW` reaches, and of pull-request copies until their change merges: a binding moves into the shard only when a change merged into the default branch held it, on a tenant that accepts `RELEASE`, and a binding no open or merged change holds is deleted on the tenant.

This spec is the normative text of accepted [RFC 0010](../rfcs/0010-deployment-external-ids.md) and [RFC 0041](../rfcs/0041-pull-request-staging.md).

## Requirements

- SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, and Datadog vendor identifiers, and the id of a HarfangLab YARA file, MUST be stored only in `.opentide/states/deployment/<uuid>.json`. A platform block MUST NOT contain `rule_id`, `rule_id_bundle`, or `rule_id::<tenant>`.
- `<uuid>` MUST be the lowercase canonical form of the rule's `metadata.uuid`, and `object_uuid` MUST equal the filename stem exactly.
- Tenant keys MUST be non-empty and MUST equal the configured tenant `name` with surrounding whitespace removed. A stored key with leading or trailing whitespace is invalid.
- External identifiers MUST be JSON strings, except a Sysdig binding, which is an object ([Sysdig bindings](#sysdig-bindings)). SentinelOne and Sysdig identifiers MUST match `0|[1-9][0-9]*`. A Sysdig binding is an object that holds the id, the rule's name, the policy ids deploy recorded for it, and whether it is a tuning ([Sysdig bindings](#sysdig-bindings)); a bare decimal string fails `deployment_state_shape`. Bitdefender and Graylog identifiers MUST match `[0-9a-f]{24}` (lower case; a writer lower-cases the id the vendor returns). Exabeam identifiers MUST be a canonical lower-case UUID, `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}` (a writer lower-cases the id Exabeam returns). CrowdStrike, Datadog, and HarfangLab identifiers MUST contain a non-whitespace character and are otherwise stored verbatim. Google SecOps identifiers MUST match `ru_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`.
- Writers MUST preserve unknown root keys, change only the addressed platform-and-tenant binding, sort keys at every level, use two-space JSON indentation, and write one trailing newline.
- Writers MUST remove an empty platform map and MUST delete a shard that holds no binding. A successful delete MUST remove the tenant binding, then an empty platform map, then the file when no binding remains. Readers MAY treat an empty `platforms` object and an empty platform map as no bindings.
- `.opentide/states/deployment/` MUST be committed. Implementations MUST NOT gitignore it, and MUST NOT gitignore the whole `.opentide/states/` directory.
- Whether deployment state is ignored MUST be evaluated with the repository's complete Git ignore semantics, including nested `.gitignore` files, parent-directory patterns, wildcards, negations, `.git/info/exclude`, and `core.excludesFile`. Implementations MUST NOT decide it by searching `.gitignore` text. A fail-safe false positive (reporting ignored when Git would not) is acceptable.
- Deploy MUST refuse a rule that carries a legacy external-id key on any platform block, on every deploy path, before any platform client is built and before any HTTP call (`external_id_in_rule`).
- Every platform MUST deploy to a staging tenant from a pull or merge request: create, update, disable, and delete, as the production job does. A platform that can reach a tenant only after merge does not meet this spec, and no generated job or document may tell users to give a platform no staging tenant ([Pull-request staging](#pull-request-staging)).
- Deploy MUST NOT create a remote rule for a state-backed platform unless the returned binding can be retained: not when deployment state is ignored (`deployment_state_ignored`). A run that cannot persist state retains it in the [inflight id record](#inflight-id-record), or, where it cannot publish the record, finds the rule again by its marker; only a platform that does not [adopt](#adoption) refuses the create (`deployment_state_unpersisted`).
- `DELETION` and `DISABLEMENT` without a binding MUST NOT call the vendor and MUST report `external_id_missing` at warning level.
- A run that cannot persist state MUST NOT delete a remote rule whose id the shard holds for a tenant that accepts `RELEASE`, and MUST NOT unbind or replace such a shard binding: it cannot publish the shard, so the shard would keep a dead id while the production rule is gone. Such a `DELETION` sends nothing (`deployment_state_shard_kept`); a replacement in such a run creates the new rule and leaves the shard's ([The run cannot persist state](#the-run-cannot-persist-state)). The rule that such a binding still `replaces` (a Sysdig replacement production has not finished) is the shard's too: such a run MUST NOT delete it, nor take it out of a policy to replace it, to take another rule back, or to disable the rule under another name; and while a binding still `replaces` one, the run MUST NOT do so to any other rule the inflight id record binds or lists for that rule and tenant either, since it may be the one that runs ([Sysdig replacement](platforms/sysdig-1.1.md#replacement)). Only a run that persists state, or the fold's [duplicates](#inflight-id-record), retires a shard's id.
- Before it creates a rule with no binding on a tenant, deploy on a platform that adopts MUST look the rule up on that tenant by its opentide marker, and MUST adopt the one remote rule that carries it ([Adoption](#adoption)). Deploy MUST NOT find a rule any other way: not by title, not by a substring, not by similarity. A failed lookup MUST NOT fall through to a create.
- A generated CI job MUST NOT create a state-backed remote rule unless that job publishes the returned binding to the default branch, or the platform adopts. The generated production job publishes shards under [CI requirements 1–8](#continuous-integration); the generated staging job publishes the [inflight id record](#inflight-id-record) under [CI requirement 9](#continuous-integration); any other generated job MUST refuse the create of a platform that does not adopt before the vendor call (`deployment_state_unpersisted`).
- Generated production CI MUST meet [CI requirements 1–7](#continuous-integration).
- Status and reporting interfaces MUST read vendor identifiers from deployment state only. They MUST NOT reconstruct them from rule YAML. An unreadable shard MUST be surfaced with its `deployment_state_*` code.

## Definition

### Platforms and identity

A **state-backed platform** is one whose deployer addresses the remote rule by an id the vendor assigns at create time. Only state-backed platforms have entries in a shard.

| Platform | How deploy addresses the remote rule | Deployment state |
|----------|--------------------------------------|------------------|
| `sentinel_one` | STAR rule id returned on create | **Shard** |
| `crowdstrike` | Correlation rule id returned on create (`resources[0].id`) | **Shard** |
| `sysdig` ([sysdig-1.1](platforms/sysdig-1.1.md)) | Falco rule `id` returned by `POST /api/secure/rules`, with the policies deploy added it to | **Shard** |
| `bitdefender` ([bitdefender-1.0](platforms/bitdefender-1.0.md)) | Custom rule id returned by `createCustomRule` with `returnRuleId: true` | **Shard** |
| `graylog` ([graylog-1.0](platforms/graylog-1.0.md)) | Event definition `id` returned by `POST /api/events/definitions` | **Shard** |
| `exabeam` ([exabeam-1.0](platforms/exabeam-1.0.md)) | Correlation rule `id` returned by `POST /correlation-rules/v2/rules` | **Shard** |
| `google_secops` ([google-secops-1.0](platforms/google-secops-1.0.md)) | Rule id, the last segment of the `name` returned by `rules.create` | **Shard** |
| `datadog` ([datadog-1.0](platforms/datadog-1.0.md)) | Detection rule `id` returned by `POST /api/v2/security_monitoring/rules` | **Shard** |
| `microsoft_defender` ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md)) | Graph detection-rule `id` is `opentide-` and `metadata.uuid` | None |
| `sentinel` | Analytics rule id is `metadata.uuid` | None |
| `splunk` | The saved search; no vendor-assigned id | None |
| `harfanglab` ([harfanglab-1.0](platforms/harfanglab-1.0.md#yara-files)) | Sigma: `metadata.uuid`. YARA file: the `id` the tenant gives it | **Shard**, for a YARA file only; a Sigma rule has none |
| `carbon_black_cloud` | IOC id is `metadata.uuid`; the report is matched by title | None |
| `elastic` ([RFC 0007](../rfcs/0007-elastic-security-platform.md)) | Kibana `rule_id` is `metadata.uuid` | None. Elastic never stores external ids; Kibana's internal `id` is not recorded |

A later platform that needs a vendor-assigned id joins this table and the shard's platform set through a spec change. It MUST NOT gain an id field on its rule block.

### Paths

| Path | What it is | Committed? |
|------|------------|------------|
| `.opentide/states/deployment/<uuid>.json` | Vendor ids for one rule, per platform and tenant. An authoritative record. | **Yes.** MUST NOT be gitignored |
| `.opentide/states/sharing.jsonl` | Sharing cache ([sharing.md](sharing.md#workspace-paths)). Unchanged. | No. SHOULD be gitignored |
| `.opentide/inflight/<uuid>.json` | Preview overlay ([workspace.md](workspace.md#inflight-preview-shards)). Unchanged by this spec. | Unchanged |
| `.opentide/inflight/deployment/<uuid>.json` | The [inflight id record](#inflight-id-record): what pull or merge request runs created or adopted for one rule. | **Yes**, on the default branch, by the staging job. MUST NOT be gitignored |
| `.opentide/inflight/sysdig-falco/<tenant>.json`, `.opentide/inflight/splunk-macros/<tenant>.json` | The inflight records of the name-keyed state ([Name-keyed state](#name-keyed-state-in-pull-requests)). | **Yes**, as above |

One file per rule that has at least one binding. A rule never deployed to a state-backed platform has no file. Deploying a rule to Microsoft Defender, Sentinel, Splunk, Carbon Black Cloud, or Elastic MUST NOT create one, and neither does deploying a HarfangLab Sigma rule; deploying a HarfangLab YARA file does.

A shard whose `object_uuid` is no longer in the object registry (an **orphan shard**) is retained. It is the handle for a remote rule that may still exist after its YAML was removed. `opentide deploy` reports its bindings as retirable; only `opentide deploy --prune` on a run that includes the `RELEASE` strategy deletes the remote rule and then the binding, as for a `DELETION` status ([deployment.md](deployment.md#retiring-deleted-rules)). No other command deletes orphan shards.

### Shard format

The file is UTF-8 JSON holding one object.

| Field | Required | Meaning |
|-------|----------|---------|
| `schema` | yes | The string `deployment.state::1.0`. |
| `object_uuid` | yes | `metadata.uuid` of the rule, lowercase canonical (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, hex digits `0-9a-f`). MUST equal the filename stem exactly. |
| `platforms` | yes | Map of state-backed platform identifier to a map of tenant key to external id. |

Inside `platforms`:

| Platform key | External id |
|--------------|-------------|
| `sentinel_one` | Canonical decimal integer as a string: no sign, no leading zero (`"12345"`, `"0"`). |
| `crowdstrike` | The create-response id, verbatim, as a string. MUST contain a non-whitespace character. It is not parsed as an integer. |
| `sysdig` | An object, `{"id": "<decimal>", "name": "<rule name>", "policies": [<int>, …]}`, with an optional `tuning`, and `replaces` with `replaces_name` and an optional `replaces_tuning` ([Sysdig bindings](#sysdig-bindings)). Only the object form: a bare decimal string fails `deployment_state_shape`. |
| `bitdefender` | 24 lower-case hex digits as a string (`"6372b7a3897aaa77ee021642"`). |
| `graylog` | 24 lower-case hex digits as a string (`"65f1c0de2a3b4c5d6e7f8091"`). |
| `exabeam` | A lower-case canonical UUID as a string (`"016dbc1d-a727-43df-a143-9546dcc81a5a"`). |
| `google_secops` | `ru_` and a lower-case canonical UUID, as a string (`"ru_cfc80c6b-f918-42ed-8d5c-9518c13586c1"`). Never a revision (`…@v_…`) and never the full resource name: the instance comes from the tenant. |
| `datadog` | The create-response `id`, verbatim, as a string (`"q7x-2mf-k9d"`). MUST contain a non-whitespace character. No pattern is set: Datadog does not document the format ([datadog-1.0](platforms/datadog-1.0.md#rule-id)). |
| `harfanglab` | The `id` of the create answer for a YARA file, verbatim, as a string (`"yara-file-a1"`, an opaque example). MUST contain a non-whitespace character. No pattern is set. Only a YARA file has a binding. |

A platform key outside this table fails `deployment_state_platform`. A tenant key that is empty, or that has leading or trailing whitespace, fails `deployment_state_shape`. A non-string id (other than a Sysdig binding object), or an id that breaks its platform's pattern, fails `deployment_state_shape`. There is one binding per platform-and-tenant pair.

#### Sysdig bindings

Sysdig runs a rule only through a policy, and deploy reconciles the rule's policy membership against what it added before ([sysdig-1.1](platforms/sysdig-1.1.md#reconcile)). The Sysdig binding therefore records more than the id:

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `id` | string | yes | The Sysdig rule id, a canonical decimal integer. |
| `name` | string | yes | The rule's name as deployed, non-blank: a dry run compares it with the block to show a rename, and a delete needs no `GET`. |
| `policies` | list[integer] | yes | The ids of the policies deploy recorded as desired and that still hold the rule, each at least 1, ascending, distinct. Empty for a tuning and for a disabled rule. |
| `replaces` | string | no | The id of the rule a replacement is retiring, a canonical decimal integer, until that rule is deleted, or, in an inflight id record, while the shard still binds it ([sysdig-1.1](platforms/sysdig-1.1.md#replacement)). |
| `replaces_name` | string | with `replaces` | That rule's name, non-blank, recorded at the replacement's create. |
| `tuning` | `true` | no | The rule `id` is a tuning (`append_to_rule`): it shares the tuned rule's name and joins no policy, so a delete or prune leaves no policy and needs no `GET`. `policies` is then empty. |
| `replaces_tuning` | `true` | no, only with `replaces` | The rule `replaces` names is a tuning, recorded at the replacement's create, so retiring it leaves no policy. |

`tuning` and `replaces_tuning` are written only as `true`, and only when they hold: absent means false, and `false` fails `deployment_state_shape`, so a rule that is not a tuning keeps the binding it had before deployment-state 1.15. A binding with `tuning` and a non-empty `policies` fails `deployment_state_shape`. No released opentide wrote a Sysdig object binding before this revision, so no binding of a tuning lacks the key.

Other keys fail `deployment_state_shape`, and so does a bare canonical decimal string, the form sysdig-1.0 described: Sysdig deploy had no users before sysdig-1.1, so no such binding exists to read. Writers MUST write the object form, with `policies` ascending.

Root keys other than `schema`, `object_uuid`, and `platforms` are allowed. A writer MUST preserve them, so a newer field survives an older CLI.

The JSON Schema [schemas/deployment.state.1.0.schema.json](../schemas/deployment.state.1.0.schema.json) is a checker artifact for the file content. It cannot see the filename, so filename equality and the case rule below are checked by the reader, not by the schema.

### Sysdig Falco definitions state

The organisation's Falco macros and lists for Sysdig ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md)) are tenant configuration, not objects: they have no uuid and no shard. Each Sysdig tenant that holds entries has one state file, `.opentide/states/sysdig-falco/<tenant>.json` (`sysdig.falco.state::1.0`), beside the shard directory and committed with it:

```json
{
  "entries": [
    {
      "append": false,
      "id": "7311",
      "kind": "list",
      "name": "ci_runners",
      "version": 2
    }
  ],
  "schema": "sysdig.falco.state::1.0",
  "tenant": "sysdig-eu3"
}
```

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `schema` | string | yes | `sysdig.falco.state::1.0` |
| `tenant` | string | yes | The configured tenant `name`, equal to the file's stem |
| `entries` | array | yes | Non-empty; one per entry deploy wrote or a person adopted, sorted by `kind`, `name`, then `append` (`false` first) |
| `entries[].kind` | string | yes | `macro` or `list` |
| `entries[].name` | string | yes | `^[A-Za-z_][A-Za-z0-9_]*$` |
| `entries[].append` | boolean | yes | Whether the entry appends |
| `entries[].id` | string | yes | The Sysdig id, a canonical decimal integer |
| `entries[].version` | integer | no | The entry's `version` as deploy last left it, at least 1 |

A (kind, name, append) appears once: it is the key deploy addresses the entry by, so a renamed entry is a new key, and no replacement is recorded ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#lifecycle)). Other keys, a duplicate key, unsorted entries, or a `tenant` that differs from the stem fail `deployment_state_shape`. Writers use the canonical form below, delete a file whose last entry is removed, and change only the entries the run addressed. The files are not read as shards: `.opentide/states/deployment/` holds shards only. Otherwise they are deployment state like the shards: [Writes](#writes), [the run cannot persist state](#the-run-cannot-persist-state) (a pull-request run adopts an entry by its key and records it in `.opentide/inflight/sysdig-falco/<tenant>.json`, [Name-keyed state in pull requests](#name-keyed-state-in-pull-requests)), [Git policy](#git-policy), and [Continuous integration](#continuous-integration) apply to `.opentide/states/sysdig-falco/` as to `.opentide/states/deployment/`, and the production write-back stages and replays both. The JSON Schema [schemas/sysdig.falco.state.1.0.schema.json](../schemas/sysdig.falco.state.1.0.schema.json) is a checker artefact, as the shard's is.

### Splunk search macros state

The organisation's Splunk search macros ([splunk-macros-1.0](platforms/splunk-macros-1.0.md)) are tenant configuration, not objects: they have no uuid, no shard, and no vendor-assigned id. Each Splunk tenant that holds macros opentide deployed has one state file, `.opentide/states/splunk-macros/<tenant>.json` (`splunk.macros.state::1.0`), beside the shard directory and committed with it. It records which identities opentide owns on the tenant, so that deploy never writes or deletes a macro it did not create or that a person did not adopt:

```json
{
  "entries": [
    {
      "app": "search",
      "arity": 2,
      "name": "corp_process_by_user",
      "owner": "nobody",
      "sharing": "app",
      "updated": "2026-12-16T14:02:11+00:00"
    }
  ],
  "schema": "splunk.macros.state::1.0",
  "tenant": "splunk-prod"
}
```

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `schema` | string | yes | `splunk.macros.state::1.0` |
| `tenant` | string | yes | The configured tenant `name`, equal to the file's stem |
| `entries` | array | yes | Non-empty; one per macro deploy wrote or a person adopted, sorted by `app`, `name`, then `arity` |
| `entries[].app` | string | yes | The app the stanza is in, non-blank |
| `entries[].name` | string | yes | `^[A-Za-z0-9_-]+$`, without the argument count |
| `entries[].arity` | integer | yes | The number of arguments, at least 0 |
| `entries[].owner` | string | yes | `nobody` |
| `entries[].sharing` | string | yes | `app` or `global`, as deploy last left it |
| `entries[].updated` | string | no | The stanza's `updated` as deploy last read it back; absent on an adopted macro until deploy writes it |

An (app, name, arity) appears once: it is the identity deploy addresses the stanza by, so a rename, a change of argument count or a move to another app is a new identity, and no replacement is recorded ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#lifecycle)). Other keys, a duplicate identity, unsorted entries, an `owner` other than `nobody`, a `sharing` other than `app` or `global`, or a `tenant` that differs from the stem fail `deployment_state_shape`. Writers use the canonical form, delete a file whose last entry is removed, and change only the entries the run addressed. Otherwise the files are deployment state as the Sysdig Falco state files are: [Writes](#writes), [the run cannot persist state](#the-run-cannot-persist-state) (a pull-request run adopts a macro by its identity and records it in `.opentide/inflight/splunk-macros/<tenant>.json`, [Name-keyed state in pull requests](#name-keyed-state-in-pull-requests)), [Git policy](#git-policy), and [Continuous integration](#continuous-integration) apply to `.opentide/states/splunk-macros/` as to `.opentide/states/deployment/`, and the production write-back stages and replays it too. The JSON Schema [schemas/splunk.macros.state.1.0.schema.json](../schemas/splunk.macros.state.1.0.schema.json) is a checker artefact; fixtures are under [fixtures/deployment/splunk-macros/](../fixtures/deployment/splunk-macros/).

### Applied exclusions state

`.opentide/states/exclusions/<uuid>.json` (`exclusions.state::1.0`, [schema](../schemas/exclusions.state.1.0.schema.json)) records, per platform and tenant, the exclusions the last recorded deploy of a rule applied. Its shape and meaning are in [exclusions](exclusions.md#the-record). It is not part of the shard: a shard exists only for a platform whose vendor assigns the rule id, and holding one means the rule is on the tenant.

It follows the shard's [canonical form](#canonical-form), its durable writes, its [Git policy](#git-policy), and the production job's overlay, staging, replay and recovery ([Continuous integration](#continuous-integration) requirements 2 to 6), with these differences:

- a file that does not read, or whose name is not its `object_uuid`, never refuses a deploy: the run warns `exclusion_state_unreadable`, and the next write for that rule replaces it. The hygiene job fails on it (exit 2), because it cannot tell what is applied;
- an ignored directory does not refuse a deploy either: `deployment_state_ignored`, as a warning;
- on a replay, this run's list for a (platform, tenant) replaces the tip's, with no conflict: the later deploy is what the tenant holds;
- the staging job never writes or commits it, and a retired or pruned rule's list is removed.

### Drift

`opentide drift` ([drift](drift.md)) is a read-only consumer of bindings, of the Sysdig Falco state files and of the Splunk search macros state files above. It reads the vendor ids from them, as every status and reporting interface does, and MUST NOT write, repair or remove either. A rule to deploy whose platform assigns ids and which has no binding on a tenant is reported `not_deployed`, and nothing is read from the tenant for it: drift never [adopts](#adoption). On a tenant that accepts only `PREVIEW`, drift reads a binding of the [inflight id record](#inflight-id-record) after the shard, as a pull-request run does; it never writes the record. A rule to disable or delete with no binding is skipped, as [row 4](#deploy-decisions) leaves it.

`opentide drift fix` writes deployment state only through the narrowed `opentide deploy` it runs ([deployment](deployment.md#narrowed-deploys)), under every rule of this spec: [deploy decisions](#deploy-decisions), [the run cannot persist state](#the-run-cannot-persist-state), and [continuous integration](#continuous-integration). The scheduled drift job never creates a state-backed rule, so it commits no state.

### Canonical form

Writers MUST emit exactly this form. Readers MUST reject the violations named here.

| Rule | Writers | Readers |
|------|---------|---------|
| Filename stem and `object_uuid` are the lowercase canonical uuid, and equal | MUST | Reject with `deployment_state_uuid_mismatch` |
| Two shard files whose names differ only by case, or that canonicalise to the same uuid | MUST NOT produce | Reject with `deployment_state_uuid_mismatch`, fail closed: no create for that rule |
| Tenant keys non-empty and equal to their own whitespace-stripped form | MUST | Reject with `deployment_state_shape` |
| Keys sorted at every level, two-space indent, one trailing newline, UTF-8 | MUST | MAY accept other whitespace and key order |
| No empty platform map; no file with no binding | MUST | MAY treat empty maps as no bindings |

Lookup canonicalises before it reads: the shard for a rule is the file named by the lowercase canonical `metadata.uuid`, and the tenant key is the configured tenant `name` with surrounding whitespace removed. Before treating a rule's shard as absent, a reader MUST look for a file whose name matches the canonical name case-insensitively, and MUST fail closed if one exists.

### Writes

The writers are `opentide deploy` and `opentide deploy migrate-state` (and the CI replay in [requirement 5](#continuous-integration)). A hand edit is possible; the next write overwrites only the binding it addresses.

A writer MUST read the file, change one binding, and write the rest back unchanged. Create writes the binding only after the vendor returned an id. A failed create writes nothing. A successful delete removes the binding, then an empty platform map, then the file. Writes SHOULD be durable (written to a temporary file in the same directory, flushed, and renamed over the target).

### Deploy decisions

For `sentinel_one`, `crowdstrike`, `sysdig`, `bitdefender`, `graylog`, `exabeam`, `google_secops`, and `datadog`, and for a YARA file `harfanglab`, per rule and per tenant the run selected, deploy MUST decide in this order. "Create" means a strategy other than `DELETION` or `DISABLEMENT` with no binding. `DISABLEMENT` with a binding is an update that sets the vendor's disabled state. It keeps the binding. "Binding" means the shard's binding, or, in a run that cannot persist state, the [inflight id record](#inflight-id-record)'s binding when the shard has none for that tenant (the shard wins), except a Sysdig record binding whose `replaces` equals the shard's id for that tenant, which wins over the shard's (a rename row 3c kept). An id listed under any record's `displaced` or `duplicates` is never a binding and never a lookup candidate, with one exception for Sysdig ([an id taken back](#inflight-id-record)). A tenant **accepts `RELEASE`** when its strategies include `RELEASE` (production deploys it); a **`PREVIEW`-only** tenant is one only pull-request runs reach, whose state is the record ([Inflight id record](#inflight-id-record)). The guards count a tenant as accepting `RELEASE` when another tenant of its backend does ([Tenants of one backend](#tenants-of-one-backend)). A platform **adopts** when its spec has a "Pull-request staging" section and the platform registry says so; every platform in this paragraph adopts (`harfanglab` for its YARA files; a Sigma rule keeps no id and these rows do not apply to it). A deployer plugin does not adopt.

| # | Situation | Code | Level | Result |
|---|-----------|------|-------|--------|
| 1 | A legacy key (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) at the root of **any** platform block of the rule | `external_id_in_rule` | error | The rule is refused on every path, before any client is built. No HTTP, no shard write. |
| 2 | The rule's shard, or in a run that cannot persist state its inflight id record, is unreadable, names an unsupported platform, or fails the canonical-form rules | that file's `deployment_state_*` code | error | The rule is refused for every state-backed platform. No HTTP. |
| 3 | Binding present | — | — | Update, disable, or delete. A delete removes the binding from the file it came from (then an empty platform map, then the file). In a run that cannot persist state, a shard binding on a tenant that accepts `RELEASE` is never deleted or unbound: see row 3c. |
| 3a | Binding present and deployment state ignored | `deployment_state_ignored` | warning | Proceed as row 3. |
| 3b | Binding present, the remote rule is gone (the vendor answers not found), the platform adopts | `external_id_missing` for `DISABLEMENT` with no match | warning | Look up by marker, in every run. The listing first decides whether the rule is gone: one that still holds the recorded id fails the rule and keeps the binding ([a not-found answer is not proof](#adoption)). Otherwise treated as no binding: row 4 or 7. One match: the stale binding is replaced by the adopted or created id in the file the run writes (the shard in a run that persists state, the record otherwise). No match: `DELETION` counts as deleted and the stale binding is removed; `DISABLEMENT` warns `external_id_missing` and the stale binding is removed; a create (row 7) replaces it with the new id. Which file loses the binding: in a run that persists state, the shard; in a run that cannot persist state, a record binding is removed, and a shard binding on a tenant that accepts `RELEASE` is left untouched (row 3c) for the next run that persists state, which resolves it the same way. A stale binding is never kept once a run that can write its file finds nothing. |
| 3c | Binding from the shard on a tenant that accepts `RELEASE`, strategy `DELETION`, or a replacement (a Sysdig rename), in a run that cannot persist state | `deployment_state_shard_kept` | warning | `DELETION`: no HTTP; the rule is deleted by the production run after merge. Replacement: the new rule is created, and the shard binding is left without `replaces`; the record binding is the new rule with `replaces` (and `replaces_name`, `replaces_tuning`) naming the shard's id ([Sysdig bindings](#sysdig-bindings)), so a rerun updates the new rule and keeps the old one. The fold moves it into the shard on merge and the production run finishes the replacement; an abandoned change's new rule is retired and the shard's rule left. A `DISABLEMENT` that would be a replacement (a Sysdig rule renamed while disabled) creates nothing: after the name check the run sends no write, records nothing, and leaves the shard's rule in its policies, with this warning ([Sysdig replacement](platforms/sysdig-1.1.md#replacement)). A Sysdig block renamed back to the shard rule's name and kind, which the record binding's own rule does not have, while that binding's `replaces` equals the shard's id, takes the shard's rule again and retires the record's own rule: the row protects only the shard's ids, the one it binds and the one its binding still `replaces`. While the shard's binding still `replaces` a rule, the record's rule is left on the tenant and in its policies, the record keeps no binding for this change (it lists the rule under `duplicates` unless the shard names it), and the run reports this warning: the production run, or `staging_cleanup` after it, retires it. When another open change also lists that record binding, the rule is left and only this change leaves the list ([Sysdig replacement](platforms/sysdig-1.1.md#replacement)). On a `PREVIEW`-only tenant this row does not apply: a pull-request run deletes, disables, and replaces through the binding it read. Through a legacy shard binding (one written before 1.21, or by a local run) it deletes without unbinding, since it cannot write the shard, and a replacement keeps `replaces` in the record ([Inflight id record](#inflight-id-record)); the next production `--prune` or `opentide doctor` reports the stale binding, and row 3b resolves it on the next run. |
| 4 | No binding, strategy `DELETION` or `DISABLEMENT`, the platform adopts | `<platform>_rule_adopted`, or `external_id_missing` | warning | Look up by marker ([Adoption](#adoption)). One match: disable or delete it, and record the binding of a disabled rule. None: `external_id_missing`, no write. |
| 4a | No binding, strategy `DELETION` or `DISABLEMENT`, the platform does not adopt | `external_id_missing` | **warning** | No HTTP. Nothing is known to exist on that tenant. If a remote copy exists it MUST be removed by hand. |
| 5 | No binding, create, deployment state ignored | `deployment_state_ignored` | error | No HTTP. |
| 6 | No binding, create, the run cannot persist state, the platform does not adopt | `deployment_state_unpersisted` | error | Refused before any HTTP call. |
| 7 | No binding, create, the platform adopts | — | — | Look up by marker ([Adoption](#adoption)): none, create; one, adopt (update it to the block); several, or the lookup failed, fail the rule with no write. Then record the binding ([Where a binding is recorded](#where-a-binding-is-recorded)). |
| 7a | The binding write fails after the vendor created the rule, or the binding removal fails after a successful delete | `deployment_state_write_failed` | error | The error MUST include the platform, tenant, and id. The remote rule MUST NOT be rolled back. |
| 7b | No binding, create, the platform does not adopt, otherwise | — | — | Create, then write the binding. |

Row 1 applies whatever platform is being deployed, including Sentinel, Splunk, HarfangLab, Carbon Black Cloud, and Elastic blocks, and on every path that can reach a vendor: `opentide deploy`, `deploy --dry-run`, a deploy narrowed by `--platform`, `--skip-unconfigured`, `opentide validate query --live`, and direct deployer or MCP calls. Deploy MUST NOT read a legacy key as a binding. There is no dual read.

A dry run MUST NOT call the vendor and MUST NOT write a shard or an inflight id record. Its plan shows a rule of rows 4 and 7 as `adopt` (create or adopt, decided by the lookup at deploy time); the `--json` plan action is `adopt`, and the deploy outcome reports `created` or `adopted`.

#### The run cannot persist state

A run **cannot persist state** when both hold:

- it runs in CI: Azure Pipelines (`TF_BUILD`), GitHub Actions (`GITHUB_ACTIONS`), or GitLab CI (`CI`), detected in that order; and
- it is not a release run on a push: a deploy whose run strategies include `RELEASE`, in a pipeline that is not a pull or merge request pipeline. A pull or merge request run, and a push run without `RELEASE`, cannot persist state.

Only the generated production job commits shards ([CI](#continuous-integration)). A pull or merge request run that created a remote rule and kept its id only on the runner would make every rerun, and the production run after merge on a tenant both runs reach, create another copy. Two things close that, and every platform that adopts has both:

- **Adoption** ([below](#adoption)): before a create, the rule is looked up on the tenant by its marker, so a rerun finds the copy an earlier run made even when no file holds its id.
- **The inflight id record** ([below](#inflight-id-record)): a pull or merge request run records what it created or adopted, the staging job publishes it to the default branch, and the next run of that pull request reads it after the shard. It covers what the marker cannot: a vendor search index that has not yet caught up with a create, and a rename on a platform whose marker is the name.

A run that cannot persist state therefore creates, updates, disables, and deletes on a platform that adopts. Only a platform that does not adopt (a deployer plugin) refuses its creates with `deployment_state_unpersisted`; its updates, disablements, and deletes that have a binding are allowed. On every platform, it never deletes, unbinds, or replaces a binding the shard holds for a tenant that accepts `RELEASE`, nor deletes the rule that binding still `replaces` (row 3c): there, what it deletes and replaces are only the bindings of the inflight id record, and of those none while the shard's binding there still `replaces` a rule. A `--prune` retirement of such a record binding is `skipped` with `deployment_state_shard_kept`.

**Limitation: a push run without `RELEASE`.** A branch pipeline that deploys `PREVIEW` on a push cannot persist state and has no change to record against, so it records nowhere ([below](#where-a-binding-is-recorded)): a later run finds what it created by the marker, but `retire-staging` never removes it, and a name-keyed entry it created is `*_name_taken` to every later run. This is a stated limitation, not a supported layout: `opentide setup` generates staging deploys on pull and merge requests only, and a copy such a run made is removed by hand.

A local run (no CI detected) may create; the operator commits the shard. `opentide deploy --persist-state-externally` lifts the `deployment_state_unpersisted` refusal for an operator who persists `.opentide/states/deployment/` by other means, and makes the run record bindings in the shard, not the inflight id record. Generated CI MUST NOT pass it. It does not lift `deployment_state_ignored`.

#### Tenants of one backend

Two configured tenants of a platform may name one backend: a team with a single SIEM gives it a `PREVIEW` tenant for pull requests and a `RELEASE` tenant for production. That is a supported layout. A request to either tenant reaches the same rules, so what keeps production's rule on a tenant that accepts `RELEASE` MUST keep it on the other tenant too ([opentidehq/opentide#4606](https://github.com/opentidehq/opentide/issues/4606)).

**A tenant is production's** when it accepts `RELEASE`, or when another configured tenant of the platform that accepts `RELEASE` reaches, or may reach, the same backend. Wherever this specification, [deployment](deployment.md#in-a-run-that-cannot-persist-state) or a platform's "Pull-request staging" section says what a run that cannot persist state, or `retire-staging`, does not delete or replace on a tenant that accepts `RELEASE`, it holds on every tenant that is production's. A pull request may still create, update and disable there, production's rule included: that is how a rule is tuned on the only SIEM a team has.

**The backend key.** Two tenants are compared by these `setup` values, each as the run resolves it (an environment variable or secret read, white space around it ignored):

| Platform | Backend key |
|----------|-------------|
| `sentinel` | `azure_subscription_id`, `resource_group`, `workspace_name` |
| `microsoft_defender` | `tenant_id` (an id and a domain do not tell two tenants apart) |
| `splunk` | the host of `url`, `port` (default `8089`), `app` (default `search`); not `app` for search macros, whose identity names their app |
| `sentinel_one` | `url`, `account_id`, `site_id` (none, or `0`: the account) |
| `crowdstrike` | `customer_id`, without its two-character checksum |
| `harfanglab`, `graylog` | `url` |
| `carbon_black_cloud` | `url`, `org_key` ([tenants of one organization](platforms/carbon-black-cloud-1.0.md#tenants-of-one-organization)) |
| `elastic` | `url`, `space` (default `default`) |
| `sysdig` | `url`, `api_token` |
| `bitdefender` | `url`, `api_key` |
| `exabeam` | the API's address (`api_url`, else `region`'s), `client_id` |
| `google_secops` | `instance` |
| `datadog` | the API's address (`api_url`, else `site`'s), `api_key` |

An address is compared without the letter case of its scheme and host, a default port, or a trailing `/`; `https` is meant when it names no scheme. Names and ids are compared without letter case.

- A key value that differs shows two backends. A credential (`api_token`, `api_key`, `client_id`) that differs does not: one organization can issue several. Nor does an address given by `api_url` against one given by `region` or `site`, since it may be a proxy.
- A value the run cannot resolve (a variable only the production job sets), or a required one a tenant leaves out, does not tell either. Two tenants naming the same unset variable have the same value.
- When every value is equal, the two reach the same backend. When none shows two backends and one does not tell, they **may reach** the same backend, and are treated as if they do: a copy left behind can be removed by hand, a deleted production rule is a gap in detection.

**What the shard shows.** The production tenant's binding in the rule's shard says which rule is production's:

- When the staging tenant has no binding in the shard, and its record binds the id the shard binds for the production tenant (or a Sysdig rule that binding still `replaces`, or a record binding that `replaces` either), the pull request adopted production's rule: that binding is read as the staging tenant's own by row 3c, a rename, a replacement (a rule deleted to be created again), a `--prune` retirement and `retire-staging`. A record that lists this change alone does not make the rule this change's copy. The same holds when neither the shard nor the record binds the rule on the staging tenant, since the marker would find production's.
- When the shard binds the production tenant to another id than the one a deletion names, that id is another copy, and the production tenant does not make it production's. `retire-staging` applies this to a Sysdig rule only where the two tenants may reach, but are not shown to reach, the same backend ([the `RELEASE`-tenant guard](#the-release-tenant-guard)).
- While the production tenant's Sysdig binding still `replaces` a rule, no rule the record binds on a tenant shown to reach the same backend is deleted, whatever its id, as on a tenant that accepts `RELEASE`.

`retire-staging` reads the ownership check and the [`RELEASE`-tenant guard](#the-release-tenant-guard) across the staging tenant and every production tenant of its backend. The binding of a tenant that does not itself accept `RELEASE` is removed when the guard leaves its rule, and `staging_retired` names the production tenant. A name-keyed entry the production tenant's state file names is left and removed from the record. One that only the tip defines there is handed to production when the two tenants reach the same backend, as on a tenant that accepts `RELEASE`: the record keeps it until production has taken it (below). Where they only may reach it, production does not take it, so it is the record's still, and is deleted once no change holds it.

**What has no marker is owned across the backend** ([opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)). A rule is found by its marker through either tenant. A Falco definition, a search macro and a Sysdig tuning carry none, so what binds them is read from the other tenant too, where the setup shows that the two reach the same backend (not where they only may: the entry could be another organization's):

- **A pull request through the staging tenant** binds an entry of its file that production's state file names, after one its own record names for the same key, and updates it. It writes the entry into its own record with its change, and leaves production's state file as it is. A tuning the rule's shard binds on the production tenant is the rule's to take.
- **A production run** binds an entry its file defines that the record of a `PREVIEW`-only tenant of the backend names, after its own state file and its own record, whatever became of the changes, and writes it into its state file; it never writes the record. A tuning the rule's inflight id record binds on such a tenant, or lists there under `duplicates`, is the rule's to take, and is written into the shard.

The binding is then checked, updated and written as the tenant's own. Where several files bind one Falco key to different ids and the tenant no longer holds the first, the next one it holds under that kind, name and append flag is bound, before the entry is created again. A tuning is taken as one the rule's own record lists is ([sysdig-1.1](platforms/sysdig-1.1.md#pull-request-staging)): by its id, its name and its kind, by a rule that nothing binds on the tenant or by the replacement of a rule something does. A `DELETION` or a `DISABLEMENT` takes none: an open change's tuning is its own. Drift compares an entry only the production tenant binds on that tenant, and not again on the staging tenant.

Only the tenants themselves decide everything else, by the strategies each names: which runs reach a tenant, the fold, and a `PREVIEW`-only tenant's own prune. The `deployment_state_shard_kept` message of a delete kept so names both tenants and says whether they reach, or may reach, the same backend; it MUST NOT contain a `setup` value.

**Limitations.** An address is compared as written, so one console under two names (an IP address and a host name) counts as two. A deployer plugin names no key, so each of its tenants is a backend of its own. Two tenants of one Sysdig organization that use different API tokens are not shown to be one, so a definition or tuning of one is still `sysdig_falco_name_taken` or `sysdig_rule_name_taken` through the other: give both the same token. The values compared are those of the run's own job: tenants of two organizations that name one variable, to which each CI environment gives its own value, look like one backend, so give each tenant its own variable. One run that deploys a new entry through both tenants of one backend creates it through each: a run deploys to one of them (`--strategy PREVIEW` in a pull request, `RELEASE` after the merge). `opentide validate`, which is offline and compares no `setup`, takes a base of the tenant's snapshot as the workspace's when another tenant's file names its id.

#### Where a binding is recorded

| Run | A created or adopted binding goes to |
|-----|--------------------------------------|
| Can persist state (local; a `RELEASE` run on a push; `--persist-state-externally`) | The shard (unchanged) |
| A pull or merge request run | The [inflight id record](#inflight-id-record), keyed by that change |
| Any other run that cannot persist state (a push run without `RELEASE`) | Nowhere but the `external_id_recorded` log line; the next run adopts a rule by marker, and a name-keyed entry is `*_name_taken`. Nothing retires either ([a stated limitation](#the-run-cannot-persist-state)) |

Every binding recorded anywhere is logged as `external_id_recorded` ([CI requirement 7](#continuous-integration)).

### Adoption

**Find before create.** On a platform that adopts, a rule with no binding on a tenant MUST be looked up on that tenant by its **opentide marker** before anything is written for it, in every run (local, production, pull request), and on every path that writes (`opentide deploy`, `drift fix`, MCP `deploy_rule`):

| Lookup | Result | Code | Level |
|--------|--------|------|-------|
| No remote rule carries the marker | Create (row 7), or, for `DELETION` and `DISABLEMENT`, nothing (`external_id_missing`, row 4) | — | — |
| Exactly one | **Adopt** it: update it to the block, or disable or delete it as the status says, and record its id exactly as a create's would be ([Where a binding is recorded](#where-a-binding-is-recorded)) | `<platform>_rule_adopted`, naming platform, tenant, id, and rule uuid | log record at `WARNING`, as `external_id_recorded`: it does not set `DEPLOYMENT_WARNING_RAISED` or change the exit code |
| Several | The rule fails, naming every id. Nothing is written; a person removes the extra copies | `<platform>_rule_duplicated` | error |
| The lookup fails: a non-2xx answer after the platform's retries, an answer that does not read, or a listing that reaches the platform's page cap with more to read | The rule fails. Nothing is written: a failed lookup never falls through to a create | `<platform>_rule_lookup_failed` | error |

`<platform>` is the platform identifier (`sentinel_one_rule_adopted`, `google_secops_rule_lookup_failed`). Each platform spec names its codes in its "Pull-request staging" section, and the name-keyed state its own ([below](#name-keyed-state-in-pull-requests)).

**The marker** is the rule's lowercase canonical `metadata.uuid`, written by deploy into what it sends on every create and update, in a field the vendor's listing returns, preferring one it can filter on the server, in this order:

1. a tag (`opentide_uuid:<uuid>`, or the platform's existing tag form);
2. a description line (`opentide: <uuid>`), or a field of the rule text the platform defines (a YARA-L `meta` entry).

A name is never a marker: a hand-made rule of the same name carries none, and adopting by name would take it over. A platform MAY list by name, where that is how its API lists rules (Sysdig), and then adopts only a listed rule that carries the marker. A rule kind that can carry no marker (a Sysdig tuning) is never adopted; it is only [taken](#inflight-id-record) from its own rule's state.

**One matching rule, every platform.** A match is exact, made by the client, in the case deploy writes (the lowercase uuid; no case folding):

- a tag: a whole tag, trimmed, equal to the marker;
- a description line: the **last** non-empty line of the description, trimmed, equal to `opentide: <uuid>` (Graylog 6.3 to 7.1: the last paragraph);
- a rule-text field: its value equal to the uuid (Google SecOps `meta`).

A substring, the uuid on a line with other text, a marker that is not the description's last line, or the uuid in another case is not a match. A remote rule whose id is already bound to another rule uuid, in any shard or inflight id record on that platform and tenant, or listed under any record's `displaced` or `duplicates`, is not a candidate (one exception for Sysdig: [an id taken back](#inflight-id-record)). A remote rule that carries no marker, or another rule's, is never adopted. A vendor default or built-in rule is never adopted.

**Server-side filters are an optimisation.** A listing MUST be correct without one: a platform spec MAY name a server-side filter that narrows the pages, only one verified against a tenant or a recording, and the client-side match decides whatever the filter returned (a filter that matches substrings, tokenises, or is ignored by the server must not change the outcome). An unverified filter is not sent.

**A not-found answer is not proof that the rule is gone.** A vendor answers not found for a rule the credentials or the scope of the tenant may not reach, and for one its own index has lost for a moment. When a request to a recorded id is answered not found (row 3b), deploy MUST check the listing for that id before it counts the rule as gone:

- the id is matched as the platform compares ids, on every rule the listing holds, whatever marker it carries and whatever scope it sits in;
- a listing cached before the answer that holds the id may predate the rule's deletion, so it MUST be read again once, after the answer, and replaces the cached one; a cached listing that does not hold the id serves, and so does one read after an earlier not-found answer of the run that it contradicted (credentials that reach none of a tenant's rules do not list it again for each);
- a listing that still holds the id fails the rule with `<platform>_rule_lookup_failed`, naming the id. Nothing more is written, under every strategy, and the binding is kept. Where a platform's spec already confirms the answer to a `DELETION` or a `DISABLEMENT` against a listing with a code of its own (`datadog`, `exabeam`, `google_secops`, `sysdig`: `<platform>_request_failed`; `sentinel_one`: the refusal the console answered), that code stands;
- a listing that fails, or is not complete, fails the rule as any lookup does, and the binding is kept.

This holds for every platform that adopts, wherever its spec says that a recorded rule answered not found is treated as no binding or is looked up by its marker. On a platform listed by name (Sysdig), the listings are those of the rule's name and of the name in the binding, a tuning's included, so a rule renamed on the tenant by hand is not seen. A platform MAY ask for more proof (HarfangLab, a tenant with no YARA source), and [harfanglab-1.0](platforms/harfanglab-1.0.md) reads its listing once a run: one that holds the id fails the rule without a second reading. A request that names no rule UUID, which only a library caller can send, is looked up by nothing, and this check does not apply to it. A run that ignores deployment state looks nothing up and creates nothing in the rule's place (rows 3a and 5).

**Page caps and the end of a listing.** Each platform caps the pages of its listing. A listing that reaches its cap with more pages to read MUST be `<platform>_rule_lookup_failed`, and MUST NOT be read as a complete listing or as "none found": a partial listing would create a duplicate of every rule it missed. A listing ends on the API's own end marker (a null cursor or page token, the page count, a reported total), not on a short page alone where the API reports one; fewer rules read than a reported total is `<platform>_rule_lookup_failed`. A listing the vendor answers whole, without paging, fails the lookup if the answer carries a paging member.

**The listing.** Each platform spec names the call (method, path, filter if any, paging, page size, cap) and what it costs per tenant. The target is one listing per tenant per run, made on the first rule that needs a lookup on that tenant and cached for the run; a run in which every rule has a binding makes none. A listing a platform takes to settle an unconfirmed create MUST be taken after the create was sent, and replaces the cached one.

**Platforms and markers.**

| Platform | Marker | Listing | Spec |
|----------|--------|---------|------|
| `sentinel_one` | Description line `opentide: <uuid>` | `GET /web/api/v2.1/cloud-detection/rules?limit=100`, every page by cursor, cap 100 pages; `description__contains` only once verified | [sentinel-one-1.0](platforms/sentinel-one-1.0.md#pull-request-staging) |
| `crowdstrike` | Description line `opentide: <uuid>` | `GET /correlation-rules/queries/rules/v1`, every page (cap 100), then `GET /correlation-rules/entities/rules/v1?ids=` per page | [crowdstrike-1.0](platforms/crowdstrike-1.0.md#pull-request-staging) |
| `sysdig` | Tag `opentide_uuid:<uuid>`; a tuning carries none and is never adopted, only [taken](#inflight-id-record) from its own rule's state | `GET /api/secure/rules/groups?name=<name>`, one per name (listed by name, adopted by tag) | [sysdig-1.1](platforms/sysdig-1.1.md#pull-request-staging) |
| `bitdefender` | Tag `opentide:<uuid>` | `getCustomRulesList`, every page, cap 500 | [bitdefender-1.0](platforms/bitdefender-1.0.md#pull-request-staging) |
| `graylog` | Tag `opentide.<uuid>`, first of its tags (7.2 and later); description paragraph `opentide: <uuid>` (6.3 to 7.1, and still accepted on 7.2 for a definition made before the upgrade) | `GET /api/events/definitions/paginated`, unfiltered, every page until the distinct definitions reach the largest `pagination.total`, cap 50 | [graylog-1.0](platforms/graylog-1.0.md#pull-request-staging) |
| `exabeam` | Description line `opentide: <uuid>` | `GET /correlation-rules/v2/rules` | [exabeam-1.0](platforms/exabeam-1.0.md#pull-request-staging) |
| `google_secops` | `meta` entry `opentide_uuid = "<uuid>"` in the rule text | `GET {instance}/rules?view=FULL`, every page, cap 1000 | [google-secops-1.0](platforms/google-secops-1.0.md#pull-request-staging) |
| `datadog` | Tag `opentide_uuid:<uuid>` | `GET /api/v2/security_monitoring/rules`, every page, cap 1000 | [datadog-1.0](platforms/datadog-1.0.md#pull-request-staging) |
| `harfanglab` (YARA files) | Meta `id = "<uuid>"` in the YARA text; a signature without it is never adopted | `GET /api/data/threat_intelligence/YaraFile/`, unfiltered, every page, cap 1000; a candidate also holds the tenant's YARA source; a recorded id answered 404 is gone only when no source lists it | [harfanglab-1.0](platforms/harfanglab-1.0.md#yara-files) |
| Sysdig Falco definitions | (kind, name, append) | [sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#pull-request-staging) | |
| Splunk search macros | (app, name, arity) | [splunk-macros-1.0](platforms/splunk-macros-1.0.md#pull-request-staging) | |

### Inflight id record

`.opentide/inflight/deployment/<uuid>.json` (`inflight.deployment::1.0`) holds what pull or merge request runs created or adopted for one rule, per platform and tenant. It sits beside the inflight shards ([workspace](workspace.md#inflight-preview-shards)) and is not one: a reader of shards MUST read only the `*.json` files directly under `.opentide/inflight/`.

**The shard is the state of the tenants production deploys; the record is the state of the tenants only `PREVIEW` reaches.** On a tenant that accepts `RELEASE`, the record holds a pull-request copy only until its change merges and a push that has the rule folds it. A binding moves into the shard only when a change merged into the default branch held it, on a tenant that accepts `RELEASE` ([fold](#on-merge-fold)). A binding on a `PREVIEW`-only tenant is never folded: it stays in the record as that tenant's state. A binding no open change and no merged change holds is deleted on the tenant ([Closed without merging](#closed-without-merging)).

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

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `schema` | string | yes | `inflight.deployment::1.0` |
| `object_uuid` | string | yes | As in the shard: lowercase canonical, equal to the filename stem |
| `platforms` | object | yes | Platform to tenant to binding; an empty object when the record holds only `displaced` or `duplicates` entries. A state-backed platform's binding has exactly the shard's shape and pattern ([Shard format](#shard-format)). A HarfangLab YARA file's binding is state-backed, the id the tenant gave it. The six platforms that keep no id, or keep none for a kind (`sentinel`, `microsoft_defender`, `splunk`, `harfanglab` Sigma rules, `carbon_black_cloud`, `elastic`), are recorded with the address deploy derives for the rule (a non-blank string: the Sentinel analytics rule id, the Defender detection-rule id, the Splunk saved-search name, the HarfangLab rule id, the Carbon Black Cloud IOC id, the Elastic `rule_id`), on a `PREVIEW`-only tenant always (it is that tenant's state), and on a tenant that accepts `RELEASE` only for an address production does not deploy there (a new rule, or a renamed address, until its change merges), so that a closed pull request's staging copy can be removed. Whether production deploys an address there is decided against every rule at the fetched default-branch tip that targets that platform and tenant, not only the rule at the same path: the addresses are the union of those derived under the pull request's configuration and under the tip's `.opentide/configurations`. **Production's address** ([opentidehq/opentide#4643](https://github.com/opentidehq/opentide/issues/4643), [opentidehq/opentide#4645](https://github.com/opentidehq/opentide/issues/4645)): a rule's address is production's under the status its block has and, when `[promotion]` is on and moves that status, under the promoted one too, since a merge whose production run failed leaves the rule at its staging status with its copy, the merged rule, on the tenant. A status that deletes the rule makes no address production's: a copy a pull request puts back is that request's own. **Limitation.** `[promotion]` counts by its configuration, not by whether a run promotes. Where it is on and the pipeline never promotes (`--skip-promotion`, runs that are not a push to the default branch), a rule the default branch holds at a promotable status counts as production's though nothing deploys it, so a pull request's edit of it is neither recorded nor cleaned up. Such a repository sets `[promotion] enabled = false`. The same definition holds in the [fold](#on-merge-fold) and in [the `RELEASE`-tenant guard](#the-release-tenant-guard). When the tip's rules or its configuration cannot be read, or a rule at the tip cannot be routed, the run records no derived address on any tenant that accepts `RELEASE` and reports `derived_address_tip_unread` (warning) once; a `PREVIEW`-only tenant still records. A pull-request run that finds production now deploys the address its record holds for that rule and tenant removes that binding (with its changes) from the record: the address is production's. When a pull-request run binds a different address than the one the record holds for that rule and tenant (a Splunk rename, a Splunk `correlation_search` flip), the old address moves to `duplicates`, never overwritten, so `staging_cleanup` deletes it after the platform's full ownership check and [the `RELEASE`-tenant guard](#the-release-tenant-guard); an address equal to the binding is never listed there (it is taken out if it was). The new binding's `changes` list holds only this run's change: the changes that held the old address do not follow it. An open pull request whose staging copy was moved to `duplicates` this way simply recreates its own address on its next run, moving the other one to `duplicates` in turn; this is staging churn, harmless, since the guard leaves any address production deploys. The fold writes no `displaced` for these platforms: it removes a derived binding, or moves its address to `duplicates` when the tip does not deploy it ([On merge](#on-merge-fold)) |
| `changes` | object | yes | The same platform and tenant keys as `platforms` (empty when `platforms` is); each value is the non-empty list of the pull or merge requests that hold the binding, open or merged into the default branch, sorted by `platform` then `number`, one entry per change. A binding with no change left is deleted, not kept ([Closed without merging](#closed-without-merging)) |
| `displaced` | object | no | Platform to tenant to a non-empty list of bindings, each in the shard's shape, sorted by id: remote rules the [fold](#on-merge-fold) took out of the shard, which `staging_cleanup` deletes on the tenant whatever any change's state. The shard was the proof of ownership, so their retire skips the marker requirement. Absent when empty |
| `duplicates` | object | no | The same shape: ids the record replay found in conflict (two record ids for one platform and tenant, [Concurrency](#concurrency)), ids the no-forge fold would not let displace a shard binding, and, for the six platforms that keep no id (`sentinel`, `microsoft_defender`, `splunk`, `harfanglab` Sigma rules, `carbon_black_cloud`, `elastic`), the rule's former addresses on that tenant that a pull-request run replaced (non-blank strings, sorted, distinct, never the binding), and, for Sysdig, the rules a pull-request run stopped binding and left on the tenant, and those [the `RELEASE`-tenant guard](#the-release-tenant-guard) leaves to production ([below](#inflight-id-record)); `staging_cleanup` deletes them after the full ownership check. Absent when empty |
| `changes…[].platform` | string | yes | `github`, `gitlab`, or `azure`, as the inflight shard's `change.platform` |
| `changes…[].number` | integer | yes | The pull request number, or the merge request IID, at least 1 |
| `changes…[].url` | string | yes | The change's URL |
| `changes…[].version` | integer | yes | The rule's `metadata.version` this change last deployed to the tenant, at least 1 |
| `changes…[].recorded_at` | string | yes | ISO-8601, when this change last deployed to the tenant |
| `changes…[].merged` | boolean | no | `true` once the change merged into the default branch; set by the [fold](#on-merge-fold), never by a pull-request run. Absent while the change is open. Only `true` is written |

The file follows the shard's [canonical form](#canonical-form) and [writes](#writes) rules (sorted keys, two-space indent, one trailing newline; one binding changed per write; an empty platform map removed; a file holding no binding, no `displaced` and no `duplicates` entry deleted, not written; unknown root keys preserved). A record is valid when it holds at least one of a non-empty `platforms`, `displaced`, or `duplicates`: after a [fold](#on-merge-fold) moves its last binding into the shard, it may hold only a `displaced` id, with `platforms` and `changes` empty. A platform key outside the record's platforms fails `deployment_state_platform`; a binding that breaks its pattern (in `platforms`, `displaced` or `duplicates`), `platforms` and `changes` with different keys, an empty, unsorted or repeated change list, `merged` other than `true`, or an empty or unsorted `displaced` or `duplicates` list, an empty `displaced` or `duplicates` map or per-platform map, or a record holding none of `platforms`, `displaced`, and `duplicates` fail `deployment_state_shape` (a derived-address `duplicates` entry must be a non-blank string); a filename that differs from `object_uuid` fails `deployment_state_uuid_mismatch`. The JSON Schema [schemas/inflight.deployment.1.0.schema.json](../schemas/inflight.deployment.1.0.schema.json) is a checker artefact; fixtures are under [fixtures/inflight/deployment/](../fixtures/inflight/deployment/), checked by `scripts/inflight_deployment_fixtures.py`.

**Who writes it.** A pull or merge request run (`opentide deploy` with CI change metadata, [workspace](workspace.md#ci-metadata-sources)) that created or adopted a binding, or used one the record holds, whichever change made it, adds its change to that binding's list (or refreshes its `version` and `recorded_at`). A delete it made removes a record binding, never a shard binding of a tenant that accepts `RELEASE` (row 3c). A run that wrote the rule on the tenant and then failed (a later request of the same write, or the cleanup of an earlier name, was refused) MUST record the id or address it wrote like any other: nothing else would name the copy, and no cleanup would find it ([opentidehq/opentide#4646](https://github.com/opentidehq/opentide/issues/4646)). On a `PREVIEW`-only tenant it also writes the bindings of rules the default branch holds: the record is that tenant's state. A run with no change metadata never writes it. The generated staging job publishes it ([CI requirement 9](#continuous-integration)).

**A Sysdig binding a run replaces in the record** ([opentidehq/opentide#4575](https://github.com/opentidehq/opentide/issues/4575)). When a pull or merge request run binds another Sysdig rule id than the record's, the former id MUST NOT be forgotten:

- When the run left that rule on the tenant (a change renames its own rule again beside the shard's rule that row 3c keeps), the former binding goes to `duplicates`, without `replaces`, `replaces_name`, or `replaces_tuning`. When the run deleted that rule, or found it gone, it is not listed.
- The rule the former binding was replacing is listed the same way when the new binding no longer names it.
- When the former binding is the rule the shard binds too (the change that made it is still open, and its rule reached the default branch another way), the new binding's list holds this run's change alone: the other changes go by the shard's rule, and the merge of one of them MUST NOT move the new rule into the shard.
- An id the new binding names (its own, or its `replaces`), and an id the shard's binding names (the same two), MUST NOT be listed, with one exception: an entry the shard has bound since it was listed stays for as long as the record binds a rule the shard does not name, for the [fold](#on-merge-fold) to tell that this binding is the older one.
- When the run goes by the shard's binding while the record binds another rule that lists its change (an earlier run of the change made it, and production moved on since), the run takes its change off that list. When no change is left, the binding goes, and its rule (and the one it `replaces`) goes to `duplicates` as above. Else the change, once merged, would put its older rule in the place of the one production runs.
- On a tenant that accepts `RELEASE`, a rename again whose record binding (one with `replaces` the shard's id) lists another open change besides the run's is not made: that rule is the other change's staging copy too, and `staging_cleanup` would delete it from the list while that change is open. The run writes nothing on the tenant, under `DISABLEMENT` too, leaves the binding and its list as they are, and reports the rule `skipped`, with the warning `sysdig_rule_shared`, saying that the rename waits until the other change merges or closes (two changes that share a rule and both rename it therefore wait for one another, whatever the names) ([Sysdig replacement](platforms/sysdig-1.1.md#replacement)).
- The same holds when the run goes by the shard's binding because the record's is older (its `replaces` names a rule the shard no longer binds): a deploy that would create or take back another rule (a rename, or the shard's rule gone from the tenant), and so take the place of a record binding that lists another change, is not made. The run still takes its own change off that list, as any run that goes by the shard's binding does; the binding and the other changes stay. The rename is made only when the rule [adopted](#adoption) under the new name is the record binding's own, which the changes then share.
- Where no shard binds the rule, the changes share one copy that holds the last run's version ([Who reads it](#inflight-id-record)), and a rename replaces that copy for all of them, as any other edit does.
- A rename back to the shard rule's name retires the change's own rule instead (row 3c), so nothing is listed. When the shard's rule is gone from the tenant, the run creates a rule of that name in its place, and the change's own rule is listed as after any rename again; that rename too is not made when the binding lists another open change (`sysdig_rule_shared`, as for a rename again).
- A block that has the name and the kind (a tuning or not) of the record binding's own rule is neither: the run updates that rule, whatever its `replaces` names, also when both rules have one name.

**An id taken back.** A Sysdig rule listed under `duplicates` of the record of the same rule uuid, on the same tenant, is a lookup candidate for that uuid in every run, under the other conditions of [Adoption](#adoption): it has the block's name and carries the marker. A tuning carries no marker, so it is a candidate only by the list: the entry is a tuning of the block's name, no other shard or record holds the id, and the tenant holds that id as a custom tuning of that name. In a run that persists state, a tuning the record of the same rule uuid *binds* is a candidate the same way ([opentidehq/opentide#4630](https://github.com/opentidehq/opentide/issues/4630)), unless the run deletes or disables the rule: a rule that is not a tuning is adopted from there by its marker, and an open pull request's copy must not hold the name against its own rule. In a run that persists state, a Sysdig rule listed under `displaced` of the record of the same rule uuid is a candidate too ([opentidehq/opentide#4702](https://github.com/opentidehq/opentide/issues/4702)): by the list, whether or not it carries the marker, since the shard it came from proved it the rule's. The entry has the block's name and kind, no other shard or record holds the id, and the tenant holds that id as a custom rule of that name and kind. A run that cannot persist state never takes one: production's former rule is not a pull request's to bind. Never a candidate: an entry of another rule's record, and an entry that has the name of the rule the record binds, whatever its kind (two runs created the rule at once; the bound one is the rule's). The write that binds the id takes it out of `duplicates` (production's leaves it there while the record binds a rule the shard did not, above) or out of `displaced` (always), and keeps the policies its entry listed, so that the next run takes the rule out of those the block does not name. A run that takes a rule from `displaced` counts the policies its entry lists as recorded: a run that disables the rule MUST take it out of them itself, since a rule found again in a policy would go on running there. Without this, a rule renamed and then renamed back in one pull request would fail `sysdig_rule_name_taken` until the next cleanup, and so would production after a merge that the fold could not confirm, or when a push takes back a rename whose merge displaced production's rule. A rule the `displaced` entry `replaces`, which nothing else then names, takes its place under `displaced` as an entry of its own (`policies` empty), unless the shard's new binding or another entry names it: a shard bound it too, so `staging_cleanup` deletes it with or without its marker.

In a run that persists state, the shard then binds the id, and a record binding of the rule the shard bound before, which that run replaces, goes too: another change's run had used the shard's rule. Until that run, `staging_cleanup` keeps the entry: on a tenant that accepts `RELEASE`, while the default-branch tip deploys the rule there under the entry's name and as its kind (a tuning or not), with a status that does not delete it (`DISABLEMENT` deletes a tuning, which cannot be disabled), retire neither deletes nor forgets it, so that a cleanup that reads the tip a production run deploys does not delete the rule that run has just taken. (A cleanup that reads a later tip, with another name, may: the next production run finds the rule gone and creates it again.) An entry is not kept when the record's binding has its name (whatever the kind), or the shard's binding or another `duplicates` or `displaced` entry has both its name and its kind: production does not take it. All of this holds for a `displaced` entry as for a `duplicates` one. A `duplicates` entry whose id the shard already binds stays while the record binds another rule, for the [fold](#on-merge-fold); a `displaced` one does not: it is left on the tenant and forgotten, as any id a shard binds.

**A shard binding the run could not write.** On a `PREVIEW`-only tenant whose shard still binds a Sysdig rule (one written before 1.21, or by a local run), a pull or merge request run that replaces that rule deletes it and cannot unbind it. The record's binding then MUST keep `replaces`, `replaces_name`, and `replaces_tuning` naming the shard's rule for as long as the shard binds it, also when a later run renames the rule again. The record's binding therefore wins over the shard's on the next run, which finds the old rule gone and updates the new one. The same holds, on any tenant, for a tuning the shard binds that the run found gone and created again. If that later run could not retire the rule it replaced, that rule goes to `duplicates`, since `replaces` names the shard's.

**Who reads it.** A run that cannot persist state reads the record after the shard: a binding in the shard for that platform and tenant wins, and the record's is used only when the shard has none, except a Sysdig record binding whose `replaces` equals the shard's id for that tenant, which wins over the shard's (a rename row 3c kept, [Deploy decisions](#deploy-decisions)). Two open pull requests that deploy one rule to one staging tenant therefore share one remote rule: the second adopts the first's copy, or reads its binding, and adds itself to the list; the tenant holds the last run's version, as [drift](drift.md#inflight) expects. A run that can persist state does not read it for bindings: it adopts by marker, excluding ids under `displaced` and `duplicates`, except a Sysdig rule under either list of the rule's own record, which it [takes back](#inflight-id-record). Name-keyed records are the exception: production reads them for ownership ([below](#name-keyed-state-in-pull-requests)).

#### On merge (fold)

A `RELEASE` run on a push MUST, before it deploys, fold every inflight id record of the workspace (not only the rules the push changed):

1. **Merged.** A change that merged into the default branch gets `"merged": true` in every list that names it. Merged means the forge reports the change merged into the default branch ([`--change-states`](#forge-answers---change-states)), or, when the forge cannot be asked or the file does not name the change, the default branch tip holds the rule at a `metadata.version` at least the change's `version`. A version alone never marks a change the forge reports open. A change merged into another base (a stacked pull request) is **closed**, not merged, for the fold as for retire: it leaves every list, as [retire](#closed-without-merging) would remove it, and a binding left with no change is left for `staging_cleanup` to delete.
2. **Into the shard,** only for a binding on a tenant that accepts `RELEASE` whose list holds a merged change:
   - the shard has no binding there: the record's binding is written to the shard, **except a rule production does not have** ([opentidehq/opentide#4644](https://github.com/opentidehq/opentide/issues/4644)): when no rule file of the workspace being pushed holds the record's `object_uuid` with a block for the platform that selects the tenant, whatever the block's status, the binding stays in the record with all its changes, the merged ones marked. Either the change took the rule back before it merged, and production never deployed it, or it merged after the commit this push deploys, whose job runs next. The push that has the rule moves the binding, and [`staging_cleanup`](#closed-without-merging) prunes it once the default-branch tip does not have the rule. A run with `--prune` does not retire it. A rule that may be in a rule file, or a rules folder, that does not read is kept the same way, since this push does not deploy it;
   - the shard holds the same id: the record's binding is only removed;
   - the shard holds a different id: the record's binding, the merged deployment, replaces the shard's, and the shard's former binding is moved to the record's `displaced` for that platform and tenant, to be deleted by `staging_cleanup`. The shard's id is retired only here, in a run that persists state, never by a pull-request run. **Except without the forge:** a binding whose only merged changes were marked by the version fallback (the forge was not asked) never displaces a shard binding; it may fill an empty slot or confirm the same id, and otherwise its id goes to the record's `duplicates` and the shard's binding stays. **Except a rule production took back:** when the record's `duplicates` lists the Sysdig rule the shard binds, production took it back while a pull-request run that knew only the shard before wrote the record's binding, and the two were replayed together ([an id taken back](#inflight-id-record)). That binding displaces nothing, confirmed or not: its id goes to `duplicates`, the shard's binding stays, and the shard's id leaves `duplicates`. A `displaced` entry of the id the shard binds says no such thing, since a fold whose shard could not be saved leaves one ([Saving a fold](#saving-a-fold)): the merged binding displaces it as ever, and when it goes to `duplicates` instead, the shard's id leaves `displaced`. **Except a Sysdig rule production does not deploy:** below.

   **A Sysdig binding takes the place of the shard's only when production deploys that rule** ([opentidehq/opentide#4590](https://github.com/opentidehq/opentide/issues/4590)). A Sysdig rename makes another rule, and a change can merge without the rename its earlier run deployed (it took its file back, and no later run of it deployed the rule). So where the shard holds a different id, the merged binding, confirmed or not, MUST NOT be written to the shard unless the workspace being pushed gives the rule the binding's `name` and kind (a tuning or not) on that tenant. The name is the one the tenant is sent, its `[[modifiers]]` applied, under the status `[promotion]` moves the block to (its own, when promotion is off or does not move it): the fold runs before the promotion, so a rename merged at a staging status is production's when that status is promoted. A block whose status then deletes the rule, or is not one the push's strategies deploy to the tenant, or whose `tenants` leave the tenant out, gives it no name there. Otherwise, when the binding's list also holds a change that did not merge, confirmed or not, and whether or not production took the shard's rule back (above), only the merged changes leave the list and the binding stays in the record: it is that change's staging copy. When every change on the list merged, the binding goes to `duplicates` without `replaces`, `replaces_name`, or `replaces_tuning`, and the shard keeps its own, exactly as for a merge the forge did not confirm. When the fold cannot tell (the rule's status maps to no strategy, a modifier error, a block its model refuses, or no rule of the workspace has the record's `object_uuid` while a rule file, or the rules folder, does not read), it MUST leave the shard as it is and keep the binding with every change on its list that did not close, and it MUST NOT mark one of them `merged`: a change marked merged is not asked of the forge again, and the push that decides needs its answer. It reports `sysdig_production_name_unread` (warning) with the reason: the next push that can read the rule decides.

   A Sysdig binding whose `replaces` equals the shard's id, and which production deploys, is not a displacement: it is written to the shard with its `replaces`, and the production run then finishes the replacement (retires the old rule, drops `replaces`). Without the forge it is held like any version-merged binding: the shard keeps its own, and the record's binding goes to `duplicates` without `replaces`, `replaces_name`, or `replaces_tuning`. When the production run deploys that name, it [takes that rule back](#inflight-id-record) and retires the shard's former rule itself; when it does not, `staging_cleanup` deletes the duplicate after the ownership check.

   When the fold removes a Sysdig binding from the record without writing it to the shard (the shard holds the same id already, or the binding goes to `duplicates`), the rule it `replaces` is listed under `duplicates` as an entry of its own (`policies` empty), unless the shard names that rule (its binding, or the rule its binding `replaces`) or `displaced` lists it: the retire of that rule has not run, or failed, and nothing else would name it.

   The same for a shard binding the fold overwrites. When the shard's Sysdig binding still `replaces` a rule (production had not finished that replacement), and the record's binding takes its place with a `replaces` of its own, the rule the former binding was replacing is listed under `duplicates`, unless the new binding or `displaced` names it ([opentidehq/opentide#4603](https://github.com/opentidehq/opentide/issues/4603)). A binding that goes to `displaced` keeps its `replaces` there, and `staging_cleanup` retires that rule first, once [production has finished](#the-ownership-check).

   A derived-address binding on such a tenant is removed ("dropped") only when the fetched default-branch tip deploys that address there under the strategies this push deploys (not `RELEASE` alone), decided against every rule at the tip and under the status `[promotion]` moves it to ([Inflight id record](#inflight-id-record)); otherwise its address moves to the record's `duplicates` for `staging_cleanup`. When the workspace being pushed cannot be routed (a rule whose status maps to no strategy, or a modifier error), the fold cannot tell which addresses production deploys: it drops every merged derived binding as production's and reports `derived_address_production_unread` (warning) once, with the reason. The staging copy may then be left on the tenant; production's rule is never touched. A HarfangLab binding is a derived address when it equals the rule's uuid (a Sigma rule) and is otherwise a YARA file's id, folded as a state-backed one. Any open changes left in the list go with the binding: their next run reads the shard's binding.
3. **Not into the shard.** A binding whose list holds only open changes stays in the record. A binding on a `PREVIEW`-only tenant is never folded: it stays in the record as that tenant's state, keeping the newest merged change and every open one.
4. A binding that no merged change held never displaces a shard binding: when its last change closes, retire deletes it on the tenant (after the [ownership check](#the-ownership-check) and [the `RELEASE`-tenant guard](#the-release-tenant-guard)), never production's rule.

Fold calls no vendor. The production write-back stages and replays `.opentide/inflight/deployment/` with the shards ([CI requirements 4 and 5](#continuous-integration)).

##### Forge answers: `--change-states`

The fold learns which changes merged from a **change-states file**, `opentide deploy --change-states FILE` (a path relative to the working directory). Only the run that folds, a `--strategy RELEASE` run on a push in CI, reads it for the fold; every run that is given the flag validates it, `--dry-run` included. The file is a JSON object:

```json
{
  "github": {
    "41": "merged",
    "57": "open",
    "60": "closed"
  }
}
```

- A top-level key is a forge, `github`, `gitlab`, or `azure`, in that case; any other key is refused.
- A second-level key is the change number (the pull request number, or the merge request IID) as a decimal string of at least 1, with no sign and no leading zero.
- A value is `merged`, `open`, or `closed`. A change merged into a branch other than the default branch (a stacked pull request) MUST be written `closed`.
- A key written twice, at either level, is refused (a JSON parser that keeps the last value is not enough).
- `{}` is valid and means nothing is known.

The JSON Schema is `schemas/change-states.1.0.schema.json`; a reader checks for repeated keys itself, as JSON Schema cannot see them. Fixtures: `fixtures/change-states/`.

What the fold does with each answer, per change:

| Answer | The fold |
|--------|----------|
| `merged` | Merged into the default branch: `"merged": true`, and the binding may move into the shard and **displace** a different shard id ([above](#on-merge-fold), step 2). Only `merged` from the file displaces. |
| `open` | Not merged: the change stays in its list, and the binding stays in the record. |
| `closed` | Not merged: the change is taken out of every list, as [retire](#closed-without-merging) would take it out; the binding stays in the record for `staging_cleanup`. |
| Not named | Unknown: the version fallback decides (the default-branch tip holds the rule at a `metadata.version` at least the change's `version`). A change merged only by the fallback never displaces: it may fill an empty slot or confirm the same id, and otherwise its id goes to `duplicates` (a Sysdig rename too, without its `replaces`, unless production does not deploy it and an open change still holds it, [On merge](#on-merge-fold): production, when it deploys that name, [takes the rule back](#inflight-id-record) and retires the shard's former rule itself). Name-keyed change items have no `version`, so an unnamed name-keyed change is not merged. |

A file that cannot be read, is not JSON, or breaks any rule above fails the run with `change_states_invalid` (error, exit 1) before anything is folded or sent to a vendor. The message names what is wrong and where (`` `github.7` is "completed" ``, `` the key `7` is written twice ``). A run without the flag folds as if every change were unnamed.

##### Saving a fold

Each record is folded on its own, and its writes MUST be made in this order, so that no interrupted fold loses an id:

1. **A displacement,** or a rule the shard's former binding was replacing listed under `duplicates`: the record is written first, holding both its own binding and that entry (the shard's former binding under `displaced`). Then the shard, with the record's id. Then the folded record (its binding removed), which is deleted when it holds nothing ([Inflight id record](#inflight-id-record)).
2. **Neither:** the shard, if it changed, then the record.

When the shard write fails after the first record write, the shard still binds the former id, which the record lists under `displaced`, and the rule fails with `inflight_fold_failed`. When the final record write fails, the shard binds the new id while the record still holds it as a binding: the next fold sees the same id and drops the record's copy ("confirmed"), so retire never deletes a rule the shard binds ([the ownership check](#the-ownership-check)).

##### A record that cannot be folded

When a record, or its rule's shard, cannot be read or parsed, or any write of its fold fails (`deployment_state_write_failed` underneath), the record MUST be left as it was and the fold reports `inflight_fold_failed` (error, with the cause). That rule then fails with `inflight_fold_failed` on every state-backed platform, on every tenant, before any vendor call for it. The other rules fold and deploy. The run exits 1 however it ends, even when the rule is not one it deploys and even when it deploys nothing. `--json` lists each such record under `data.inflight_fold_failed`. A record keyed by a rule, the inflight id record `.opentide/inflight/deployment/<uuid>.json`, is listed as `{object_uuid, code, message}`. A name-keyed record, the Sysdig Falco or Splunk macros `<tenant>.json` ([name-keyed state in pull requests](#name-keyed-state-in-pull-requests)), which has no rule uuid, is listed as `{record, code, message}`, `record` the record's workspace-relative path with `/` separators (`.opentide/inflight/sysdig-falco/<tenant>.json`). An entry carries one of `object_uuid` and `record`, never both; a run with no other failure carries the code `inflight_fold_failed`.

Each fold outcome is logged as `inflight_folded` (`object_uuid`, `platform`, `tenant`, `outcome`), with `outcome` one of:

| `outcome` | Meaning |
|-----------|---------|
| `moved` | The record's binding, of a rule production has for the tenant, was written to an empty shard slot, or a Sysdig binding that production deploys and whose `replaces` equals the shard's id replaced it (no displacement; production finishes the replacement) |
| `confirmed` | The shard already held the same id; the record's copy was dropped |
| `dropped` | A derived-address binding on a tenant that accepts `RELEASE` was removed: the tip deploys that address there (otherwise its address went to `duplicates`, logged `duplicate`) |
| `abandoned` | Every change that held the binding closed; it stays for `staging_cleanup` |
| `displaced` | The record's id replaced a different shard id, which went to `displaced` (also logged `inflight_displaced`) |
| `duplicate` | A version-merged binding met a different shard id, a merged Sysdig binding is not the rule production deploys, or a derived address the tip does not deploy was folded; the record's id or address went to `duplicates` (also logged `inflight_duplicate`) |

#### Closed without merging

`opentide deploy retire-staging` removes the staging copies of changes that closed without merging. It runs with the staging tenants' credentials (the generated `staging_cleanup` job, [CI requirement 10](#continuous-integration)). Its input is "closed without merging": each change it is given with `--closed-unmerged <number>`, each change a [`--change-states`](#forge-answers---change-states) file answers `closed`, or, on a scheduled sweep, each change the forge reports closed and not merged into the default branch. A merged change is never retired as closed: when the CI event, or a `--change-states` answer of `merged`, marks a change named with `--closed-unmerged` as merged, the run fails `change_merged` (error, exit 1) before anything is read or sent; when the `--change-states` file answers `open` for such a change, it fails `change_open` (error, exit 1), likewise before anything is read or sent. A change named closed whose forge cannot be told (no CI forge, no `--forge`) fails `change_forge_unknown` (error, exit 1), nothing deleted. Before anything is read, the checkout's `HEAD` MUST be the commit at `refs/remotes/origin/<default branch>`: otherwise the shards, records, and rules are not the fetched tip, and the run fails `staging_tip_unread` (error, exit 1), nothing deleted. For each such change:

1. The change is removed from every list in the record that names it. A change merged into a branch other than the default branch counts as closed without merging.
2. A binding whose list is now empty (no open change and no merged change holds it) is **retired**, whether or not the default branch holds the rule: after the [ownership check](#the-ownership-check) and, on a tenant that accepts `RELEASE`, [the `RELEASE`-tenant guard](#the-release-tenant-guard), the remote rule is deleted on the tenant with the platform's delete call (its "Pull-request staging" section), and the binding is then removed. A not-found answer counts as deleted. A binding that still lists a merged change is kept: on a tenant that accepts `RELEASE` the fold takes it, on a `PREVIEW`-only tenant it is that tenant's state (step 5 says when it is retired). Retire never folds and never writes a shard: `staging_cleanup` commits only `.opentide/inflight/`.
3. Every binding under `displaced` and `duplicates` is deleted the same way, after the same checks (a `displaced` one without the marker requirement), whatever any change's state, and removed from the record.
4. A delete the vendor refuses, or an answer that does not read, keeps the binding, with an empty list replaced by the closed change (a displaced or duplicate id stays where it was), so that the next run retries it: `staging_retire_failed` (error, exit 1). A check that fails is not a failed delete: the rule is left, this record's binding is removed, and `staging_retired` names it as left. Each retired binding is logged as `staging_retired` (platform, tenant, id, rule uuid, change; deleted or left).
5. **A `PREVIEW`-only tenant's own prune.** A binding on a `PREVIEW`-only tenant whose rule the default branch no longer holds, or holds without targeting that platform and tenant, and that no open change lists, is retired the same way: the `PREVIEW`-only equivalent of `--prune`. A binding on a tenant that accepts `RELEASE` is retired so too ([opentidehq/opentide#4644](https://github.com/opentidehq/opentide/issues/4644)) when only merged changes list it, no shard binds the rule there, and the tip does not hold the rule with a block that selects the tenant, whatever the block's status: the [fold](#on-merge-fold) left it, and no push will move it. A tip that does not read keeps it (`staging_retire_failed`). A binding on a tenant the configuration no longer has is kept, with no failure: nothing can be deleted there. **Limitation.** Where `staging_cleanup` and the production job do not share a lock (GitHub Actions, Azure Pipelines), a change that adds the rule again and merges between the cleanup's checkout and its delete can lose the copy its production job just took; the rule's next deploy creates it again (row 3b).

Whether the default branch holds a rule, and whether a change merged, is read from the fetched default-branch tip and the forge, never from the pull request's merge ref. The scheduled `staging_cleanup` run is a sweep over every record: it retires every binding whose list holds no open and no merged change, and every displaced and duplicate id, not only those of the changes it was given. It also covers what the GitHub `closed` trigger misses: a stacked pull request merged into another base fires no `closed`-unmerged event, and the sweep removes it as closed.

##### The ownership check

Before retire deletes an id, it MUST hold that:

- no shard binds the id, nor names it as the Sysdig rule its binding still `replaces` (production is retiring that rule, and until its replacement has joined every policy it is the detection that runs), and no other inflight id record's binding or `displaced` or `duplicates` entry binds it, on that platform and tenant, nor does this record's own binding on another tenant of the same [backend](#tenants-of-one-backend) that a change not closed still lists (two pull requests reached one copy through two tenants: it goes with the last of them); and
- on a platform whose marker that rule kind carries, the remote rule read by id carries this rule's marker (a not-found counts as deleted). A `displaced` id skips this: the shard it came from proved ownership, and a rule deployed before the marker existed carries none; the platform's other checks (not vendor-managed, kind, name) still apply.

**While production's replacement is unfinished** ([opentidehq/opentide#4603](https://github.com/opentidehq/opentide/issues/4603)). On a tenant that accepts `RELEASE`, while the shard's Sysdig binding still `replaces` a rule, retire MUST NOT delete any Sysdig rule the record holds there: a binding, a `displaced` or `duplicates` entry, or the rule one of them `replaces`. Production has not finished, and any of them may be the detection that runs. Retire keeps the entry as it is, logs `staging_retired` as left with the reason that production has not finished replacing the rule, and exits 0 for it. A later retire, once the shard's binding has no `replaces`, deletes it.

A platform that keeps no id makes its own check, named in its "Pull-request staging" section. When any check fails, retire leaves the rule, removes this record's binding, and logs `staging_retired` as left; it is never `staging_retire_failed`, so a sweep does not fail on it forever.

When the platform's connector cannot yet make the check (it has no read by id, or no marker check), retire MUST NOT delete the rule and MUST keep the record's entry (binding, `displaced`, or `duplicates`) as it is: this is not a failed check, which removes the binding. It logs `staging_retired` as left with the reason `ownership check not available`, and the run exits 0 for it. A later retire, once the platform makes the check, deletes it.

##### The `RELEASE`-tenant guard

On a tenant that accepts `RELEASE`, or whose backend another tenant that does [shares](#tenants-of-one-backend), retire MUST NOT delete what the fetched default-branch tip would deploy there: a rule the tip holds that targets that platform and tenant (on a platform that keeps no id, the same [address](#inflight-id-record), a promoted status included), with a status that does not delete it, or a name-keyed key the tip's Falco definitions or macros file holds for that tenant. It removes the binding and leaves the rule, which production owns, logging `staging_retired` as left. This covers a rule that reached the default branch without its pull request merging (a squash or direct push, another pull request, a fork). For a Sysdig record binding on a tenant whose shard binds another id, whether it `replaces` that id or production has moved on to another rule since, what production deploys is the shard's id, so the record's rule is deleted on abandon, leaving the shard's. A production run may have just [taken it](#inflight-id-record), though, and not have written the shard to the default branch yet: the binding's rule, and the rule it `replaces`, is protected when the tip deploys the rule there under that rule's name and as its kind (a tuning or not). A binding whose `replaces` is the shard's id, under that rule's own name and kind, is not protected: the tip deploys the shard's rule by them. It is then not forgotten, since production may not have it: retire moves it to the record's `duplicates`, without the `replaces` keys, removes the binding, and logs no `staging_retired` for a rule it moves. The binding's rule and the rule it `replaces` are decided one by one. From there production [takes it back](#inflight-id-record), or, when the shard's rule has that name already, the next `staging_cleanup` deletes it. (When the binding's rule moves and the rule it `replaces` is to be deleted, that rule is listed too until its delete succeeds.) Otherwise it is deleted: left and forgotten, it would stay on the tenant with nothing naming it. Neither is done to a rule the shard names as the one its binding `replaces`: [the ownership check](#the-ownership-check) leaves it. Where the shard binds nothing, a rule at the tip of any name protects both, since it does not show which one production has, and both move to `duplicates` in the same way: a rule production deploys under another name would else be named nowhere, and a tuning, which carries no marker, could not be found again. On every other state-backed platform, a production tenant whose shard binding is another id than the record binding's does not protect it, neither the binding's own tenant nor another of its backend; the binding is protected only when the tip deploys the rule to a production tenant of the backend that the shard does not bind ([opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)): production deploys the shard's id, which a pull-request run found gone from the tenant (deleted by hand) and created again as the record's (row 3b). It is deleted after the ownership check, as a `duplicates` id is, and the rule's next production deploy creates it again from the default branch. (**Limitation.** A production run that has just adopted that copy by its marker, and has not yet published its shard, can lose it so; its next deploy creates it again too.) Where the shard binds nothing, the guard protects the binding: production's write-back may be lost or racing. On a state-backed platform the guard applies to the record's bindings, not to `displaced` and `duplicates` ids (but for the Sysdig case below): production deploys that rule there under the id its shard binds, so a displaced or duplicate id is not what it deploys. On a platform that keeps no id the address is what production deploys, and the record is no proof that it does not: retire MUST re-check the fetched tip before it deletes any derived address, a binding or a `duplicates` entry, and deletes none on that tenant when the tip cannot be read (`staging_retire_failed`, the entry kept). The guard therefore also applies to the record's `duplicates`: an address the tip deploys on that tenant (any rule at the tip, [Inflight id record](#inflight-id-record)) is removed from the list and left, logged `staging_retired` as left.

**Limitation.** Unmerged content left on a tenant that accepts both strategies (a pull request's version of a rule production also deploys) stays until that rule's next production deploy overwrites it, as on any tenant that accepts both strategies today.

The record is therefore kept until every delete it names has succeeded, and `generate inflight prune` never removes it. When the forge cannot be asked whether a change closed (no token that reads it), a change whose newest `recorded_at` is older than `inflight_max_age` ([drift](drift.md#the-drift-policy), default 14 days) and whose rule the default branch tip does not hold at its `version` is treated as closed; a later run of a change still open creates its copy again.

A Sysdig `duplicates` or `displaced` entry that a production run is about to [take back](#inflight-id-record) is neither deleted nor forgotten: it stays in the list until that run.

#### Concurrency

Four generated jobs write the record or the shards: `deploy_staging` (records, requirement 9), `inflight_shards` (inflight shards), the production write-back (shards and the fold, requirements 2 to 5), and `staging_cleanup` (records, requirement 10). Their writes MUST compose as follows:

- **Two pull requests on one rule and tenant share one id.** A run uses the record's binding whichever change made it, and adds its own change to the list (or adopts the first change's copy by marker before the record is published, and records the same id).
- **Publishing merges per binding.** A push rejected because the default branch moved is rebased; a conflict on a record is resolved by replaying this run's delta per binding and per change (`opentide deploy replay-state`): change lists are merged as the union of both sides' entries, keeping the newer `version` and `recorded_at` of a change on both sides. Two different ids for one platform and tenant are the one true conflict: the replay keeps this run's id, moves the other to `duplicates` (a `displaced` id stays under `displaced`), and reports `deployment_state_conflict`. The replay is asymmetric: the run that published last keeps its binding, and the other run's change stays in the list against an id it did not create; that pull request's next run reads the kept binding and updates it (when its Sysdig block names the rule differently, that is [a rename again](#inflight-id-record) and waits; or, for a derived address, recreates its own and moves the kept one to `duplicates`), so a conflict costs at most one extra staging copy, which `staging_cleanup` deletes.
- **A fold racing a staging add.** When the production write-back removed a binding by folding it while a staging run added a change to it, the replay keeps the binding in the record with the new change. It is not a `deployment_state_conflict` for production: the shard holds the same id, and the next fold drops the record's copy. A `merged` flag set on one side is kept.
- **One staging writer at a time.** `deploy_staging` and `staging_cleanup` MUST hold the same single queued lock ([workspace](workspace.md#ci-jobs): GitHub `concurrency` group `opentide-deploy-staging`, GitLab `resource_group`, Azure the environment lock), so a staging run and a retire never write one tenant or one record at once. On GitLab, where a tenant accepts both strategies, both use the `opentide-deploy` group the production job holds ([CI requirement 1](#continuous-integration)).

#### Forks and the job's write access

`deploy_staging` runs pull-request code in a job whose token can push to the default branch. The generated job MUST therefore run only for changes from the repository itself:

- **GitHub Actions:** `pull_request` runs from a fork get no secrets, so the generated `deploy_staging` MUST be skipped for them (`if: github.event.pull_request.head.repo.full_name == github.repository`). The workflow MUST NOT use `pull_request_target`, which would run fork code with secrets and a write token. `staging_cleanup` and the production job request `pull-requests: read` to ask the forge which changes merged or closed.
- **GitLab CI and Azure Pipelines:** a fork's pipeline runs in the fork's context, without the staging credentials or write access to the default branch; it does not deploy to staging.
- **What it may commit.** Only `.opentide/inflight/deployment/`, `.opentide/inflight/sysdig-falco/`, and `.opentide/inflight/splunk-macros/`, never `.opentide/states/` or a rule file: no more than `inflight_shards` writes today, under `.opentide/inflight/`.
- **A rejected publish.** A push refused for a reason other than a moved branch (branch protection, a token without contents write) MUST fail the job with `staging_record_unpublished`, naming the paths and the remedy: allow the workflow's token to push `[skip ci]` commits to the default branch, as `inflight_shards` needs. Until it is fixed, reruns still find their rules by marker, and nothing removes the staging copies.

#### Name-keyed state in pull requests

Sysdig Falco definitions and Splunk search macros are keyed by name: (kind, name, append) and (app, name, arity). A pull or merge request run looks an entry up by its key with the listing its platform already makes and records what it created or adopted in an inflight record per tenant: `.opentide/inflight/sysdig-falco/<tenant>.json` (`sysdig.falco.inflight::1.0`, [schema](../schemas/sysdig.falco.inflight.1.0.schema.json)) and `.opentide/inflight/splunk-macros/<tenant>.json` (`splunk.macros.inflight::1.0`, [schema](../schemas/splunk.macros.inflight.1.0.schema.json)). Each is its state file's format with a `changes` list on every entry (items `platform`, `number`, `url`, `recorded_at`, sorted by platform then number, no duplicates, and no `version`: an entry has no opentide `metadata.version`, and its own Sysdig `version` or Splunk `updated` stays as in the state file), and is read after the state file, published, folded, and retired as the inflight id record is. The record is needed for both: their state files are how deploy knows which entries it owns, and a pull-request run needs that ownership on its reruns and to remove what it created when the change closes.

- An entry's `changes` list is non-empty, and an item carries `"merged": true` once its change merged into the default branch, as in the inflight id record.
- Retire removes a closed change (one merged into another base counts as closed) from every list and deletes an entry on the tenant once no open and no merged change holds it, whether or not the default branch holds its key, after the ownership check (the state file and no other record name it; Sysdig also reads it by id and finds the same kind, name, and append and no Sysdig management) and, on a tenant that accepts `RELEASE`, [the `RELEASE`-tenant guard](#the-release-tenant-guard) (a key the tip's definitions or macros file holds for that tenant is left). An unmerged Sysdig append is retired the same way; no other run removes it. A check that fails leaves the entry and removes this record's entry, `staging_retired` as left. An entry the `RELEASE`-tenant guard leaves is instead **handed to production** ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)): retire keeps the record's entry, its list holding the closed changes, and logs `staging_retired` as left, naming production. Its key reached the default branch without its change merging, and the state file never named it, so forgetting it would make every production deploy fail `*_name_taken`. Production takes it (next bullet) and writes it into the state file, after which the next retire's ownership check fails on it and removes the record's entry; if the tip stops defining the key first, the next retire deletes it.
- The production fold moves an entry of a tenant that accepts `RELEASE` whose list holds a merged change into the state file; the same id already there is dropped from the record. For Sysdig, another id replaces the state file's entry, and the former entry goes to the record's root `displaced` for `staging_cleanup` to delete after the same check. A Splunk macro has no id, so its record has no `displaced` or `duplicates`. A change item has no `version`, so without the forge it is treated as not merged: it never folds or displaces, and the next run that can ask the forge, or the sweep, resolves it. An entry of a `PREVIEW`-only tenant is never folded: it stays in the record as that tenant's state.
- **Production reads the records for ownership.** On a tenant that accepts `RELEASE`, a production run reads the name-keyed inflight records for ownership only: an entry a record names for a change not known to be closed: an open change, a merged change (as the forge answers, or a stored `merged: true`), or a change the forge was not asked about, since a production job is often not told the change states and a change item carries no version, is the workspace's, not `*_name_taken`. An entry for which the forge reports every listed change closed is not the workspace's: it is `retire-staging`'s, and production fails `*_name_taken` on it, except an entry this run deploys (its definitions or macros file defines the key for that tenant), which is the workspace's: the entry retire handed to production. A deploy reads the records only for keys its file defines, so in a deploy such an entry is always the workspace's and this refusal never occurs; it describes only the planning view of a key the file does not define (`validate` and drift) ([opentidehq/opentide#4584](https://github.com/opentidehq/opentide/issues/4584)). For an entry it owns, production updates it as its own and writes it into the state file (it can persist state), so ownership is recorded where production keeps it; it writes nothing to the record, and the next fold drops the record's copy as the same id once a merged change holds it.
- **What left the file stays for production** ([opentidehq/opentide#4632](https://github.com/opentidehq/opentide/issues/4632)). On a tenant that is [production's](#tenants-of-one-backend), a run that cannot persist state MUST NOT delete an entry the state file names because the entry left the definitions or macros file: neither a Falco append, nor, with `--retire-definitions`, a Falco base or a Splunk macro. As in row 3c, nothing is sent, the state file keeps the entry, and the entry is `skipped` with `deployment_state_shard_kept`; a dry run shows it kept, and it does not count as a change. The production run deletes it after the merge, a base or a macro when it runs with `--retire-definitions`. A base or a macro without `--retire-definitions` is reported retirable, as in any run. On a `PREVIEW`-only tenant whose backend no other tenant shares, such a run deletes as before.
- A pull-request run adopts only an entry its state file, its inflight record, or, on a tenant of [production's backend](#tenants-of-one-backend), production's state file already names, never an unrecorded entry of the key, which stays the person's who made it ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#pull-request-staging), [splunk-macros-1.0](platforms/splunk-macros-1.0.md#pull-request-staging)).

**Limitation: a fork, or any run that cannot publish the record.** On GitHub a fork's pull request does not run the staging deploy at all ([Forks](#forks-and-the-jobs-write-access)). Elsewhere, a run whose record is never published (a fork pipeline given staging credentials by hand, a publish refused with `staging_record_unpublished`) meets this: its first run creates the entry; a rerun finds the entry of its key on the tenant, named neither by the state file nor by a record, and fails with `sysdig_falco_name_taken` or `splunk_macro_name_taken` on its own entry. The message MUST name the key and the tenant and say what to do: rerun from a branch of the repository rather than a fork, or delete the entry on the staging tenant (Sysdig: the macro or list; Splunk: the macro in its app) and rerun. A Sysdig tuning, which carries no marker, is affected the same way (`sysdig_rule_name_taken`). Other rules on the adopting platforms are not: they are found by their marker.

#### Pull-request staging

Every platform MUST meet the [rule](#requirements) that it deploys to a staging tenant from a pull or merge request. A platform whose vendor assigns the rule id MUST say, in a "Pull-request staging" section of its spec, how a pull-request run:

- finds a rule it created earlier without the shard: the marker deploy writes (field and value) and the listing call that finds it, with its cost per tenant, so that a rerun never creates a second rule;
- records the id it got, in the inflight id record;
- removes its staging copy when the pull request closes unmerged (the delete call `retire-staging` makes).

A platform that keeps no id needs no lookup, and its section (or its spec's deploy section) says what `retire-staging` deletes.

### Migration

`opentide deploy migrate-state` moves legacy ids from rule YAML into shards. It does not call a vendor API and does not deploy.

Legacy keys are read at the root of each platform block only, never inside `query`, `exclusions`, `alert`, or another nested key:

| Key | Shape |
|-----|-------|
| `rule_id::<tenant>` | scalar, integer or string (the line deploy used to write) |
| `rule_id` | map of tenant name to integer |
| `rule_id_bundle` | map of tenant name to integer or string |

The command MUST:

1. **Refuse an ignored destination.** If deployment state is ignored, exit 1 with `deployment_state_ignored` and edit no rule. The message names the ignore source and the replacement: ignore `.opentide/states/sharing.jsonl` only. The command does not edit `.gitignore`.
2. **Scan every rule file**: every `.yaml` and `.yml` file under the configured rule directory, recursively, including subfolders deploy itself skips.
3. **Collect bindings** from the keys above on every platform block.
4. **Store state-backed bindings first.** For every platform that keeps its ids in the shard (`sentinel_one`, `crowdstrike`, `sysdig`, `bitdefender`, `graylog`, `exabeam`, `google_secops`, and `datadog`: the platforms of the [shard format](#shard-format) table), copy each valid binding into the shard and make that write durable before the YAML changes. A crash between the two leaves both copies; they agree, and the next run strips the YAML.
5. **Drop every other platform's keys loudly.** For every platform that does not keep an id, including Microsoft Defender, Sentinel, Splunk, HarfangLab, Carbon Black Cloud, and Elastic, remove the legacy key without storing it and emit `external_id_unused` (warning) with platform, tenant, value, and source file. Those deployers never read the value. (A HarfangLab YARA file's id comes from the tenant's create answer, never from a rule's key.)
6. **Edit YAML surgically.** Delete the external-id lines and the `rule_id` / `rule_id_bundle` mapping blocks without rewriting the rest. Comments, key order, and unrelated whitespace stay. The edited document MUST parse to the original minus those keys, or the rule is left untouched.
7. **Leave a failing rule untouched.** On `external_id_shape`, `external_id_conflict`, `yaml_parse`, or `invalid_uuid`, that rule's YAML and shard are not modified. Other rules still migrate.

Value rules: integers become canonical decimal strings (`12345` and `"12345"` are the same id). A SentinelOne string with a sign or leading zero fails `external_id_shape` rather than being rewritten to a different integer. CrowdStrike strings are copied verbatim. An id for any other state-backed platform is checked against that platform's pattern in the [shard format](#shard-format) table (a Graylog id is 24 lower-case hex digits), and one that breaks it fails `external_id_shape`. A value that is not a string or integer, a `rule_id` / `rule_id_bundle` that is not a mapping, an empty tenant name, or an empty id fails `external_id_shape`. The same tenant bound twice on one platform, or bound to a different id than the shard already holds, fails `external_id_conflict`.

A migration is complete when the default branch contains, in one commit, every rule with its legacy keys removed, every new or changed shard, and a `.gitignore` that does not ignore `.opentide/states/deployment/`.

### Git policy

| Path | Policy |
|------|--------|
| `.opentide/states/deployment/` | MUST be committed. MUST NOT be gitignored. |
| `.opentide/states/exclusions/` | MUST be committed. MUST NOT be gitignored. |
| `.opentide/states/sharing.jsonl` | SHOULD be gitignored. Regenerable cache. |
| `.opentide/states/` | MUST NOT be gitignored as a whole. |
| `.opentide/inflight/` | MUST be committed: the inflight id records and the name-keyed records are published there ([CI requirement 9](#continuous-integration)). When Git ignores it, the staging job's publish fails with `inflight_record_ignored` (error), never silently. |

`.opentide/inflight/` MUST NOT move under `.opentide/states/`. The two roots separate who may write: `.opentide/states/` holds what production deployed, and pull and merge request jobs MUST NOT commit there ([workspace](workspace.md#inflight-id-records)); `.opentide/inflight/` holds what an open change proposes or has on staging, and it is the only root those jobs commit. With one root, that limit would depend on a list of exceptions in every generated pipeline, review rule and path filter, instead of on one path.

`opentide setup` MUST write `.opentide/states/sharing.jsonl`, not `.opentide/states/`, as the ignore line for a new repository. Setup does not rewrite an existing `.gitignore`; `migrate-state` and the create guard are what stop an old ignore from hiding shards.

### Continuous integration

These requirements apply to the production deploy job that `opentide setup` and `opentide setup ci` generate for GitHub Actions, GitLab CI, and Azure Pipelines. That job runs `opentide deploy --strategy RELEASE` on a push to the default branch and is the only generated job that commits deployment state.

1. **Queue production jobs where the provider queues without dropping runs.** GitHub Actions MUST NOT place the production job in a `concurrency` group: GitHub keeps one pending run per group and cancels an older pending run even with `cancel-in-progress: false`, and a production run deploys only its own commit's diff, so the cancelled commit's rules would never deploy and nothing would report it. Overlapping GitHub runs are bounded by requirements 2 and 5, which turn a double create into a reported `deployment_state_conflict`. GitLab CI MUST set `resource_group: opentide-production`, or `opentide-deploy` where the workspace has a tenant that accepts both strategies and the staging deploy (or a `PREVIEW` drift job) can write it: the production, staging and drift jobs then hold one group, so a production deploy and a pull-request deploy never write the tenant at once ([workspace](workspace.md#tenants-that-accept-both-strategies)). GitHub Actions and Azure Pipelines keep the locks of each job, which do not cover the other job's writes, and `opentide setup ci` warns for such a tenant. Azure Pipelines MUST use the strongest serialisation available from YAML (`lockBehavior: sequential` on the production stage) and the generated file MUST state that Azure serialises the job only when an Exclusive Lock check is configured on the protected resource the stage uses. Without that check Azure cannot serialise from YAML; requirements 2 and 5 then bound the damage.
2. **Overlay the default-branch state before deploying.** Before the dry run and the deploy, the job MUST fetch the default branch and replace `.opentide/states/deployment/` and `.opentide/inflight/deployment/` (and the name-keyed state directories and their inflight records) in the working tree with the tip's copy, then [fold](#inflight-id-record) the inflight id record. It MUST remove the directory first, so deletions on the tip hold, and MUST leave it absent when the tip has none. The tip descends from the triggering commit, so it already holds that commit's state plus every later production write-back.
3. **Write back whenever the deploy started**, including after a partial failure, a cancellation, or a timeout:
   - GitHub Actions: `if: ${{ always() && steps.deploy.outcome != 'skipped' }}`.
   - Azure Pipelines: `condition: and(always(), eq(variables['OPENTIDE_DEPLOY_STARTED'], 'true'))`, with the deploy step setting that variable before it runs.
   - GitLab CI: the write-back MUST run whenever the deploy started, including when it failed. It SHOULD run from `after_script`, gated on a marker the deploy step writes, so that it also runs for a cancelled or timed-out job where the GitLab instance and runner run `after_script` in those cases. Where the generated job cannot run it on cancellation or timeout (for example a combined script block), the generated file MUST say so in a comment; requirement 7 then keeps the ids in the job log.
4. **Stage state independently of rule files.** The job MUST stage every change under `.opentide/states/deployment/` and `.opentide/inflight/deployment/` (the fold) unconditionally. It MUST commit a rule file the deploy changed (a promotion rewrites `status`) only if `opentide validate --strict` passes on exactly those files. The file list MUST be read NUL-delimited (`git diff -z --name-only`, read with `read -r -d ''` in bash), and `opentide validate --file` MUST fail when any given `--file` target matches no object. A rule file that fails validation is left out and the job fails after the state is pushed; it MUST NOT cost a shard. The commit message carries `[skip ci]`.
5. **Replay on conflict.** When the push is rejected because the default branch moved, the job rebases. If the rebase conflicts, the job MUST abort it, reset to the new tip, and replay this run's state delta per platform and tenant onto the tip's shards and inflight id records (`opentide deploy replay-state <state-commit>`), never by copying whole files. Bindings this run did not touch, and shards others deleted, keep the tip's value. When the same binding changed on both sides, the replay MUST keep this run's binding, report `deployment_state_conflict` with both values, publish the resulting state, and fail the job so an operator can remove the duplicate remote rule.
6. **Recover on every terminal failure.** Once the state commit exists, every terminal failure of the write-back (push retries exhausted, fetch failure, replay failure) MUST print the deployment-state diff of that commit and make a best-effort push of the commit to `refs/opentide/deployment-state/<commit>` (for example from a shell `trap` on `EXIT`), then fail the job. One ref per commit, so a later failure does not overwrite an earlier one.
7. **Ids in the log.** Every binding deploy records MUST be logged as `external_id_recorded` (platform, tenant, id, rule uuid) at `WARNING`, so it is visible at the default console level and the CI log holds every id even when the write-back never ran. `external_id_recorded` is a log record, not a diagnostic: it does not set `DEPLOYMENT_WARNING_RAISED` or change the exit code.
8. **Retire deleted rules.** The job MUST pass `--prune` on its `--strategy RELEASE` dry run and deploy, so a rule whose file the push deleted is retired from the tenants it reached ([deployment.md](deployment.md#retiring-deleted-rules)). A pipeline generated with `--no-prune` omits it; the choice is recorded in the generated file's header and kept by later regenerations until `--prune` is passed. Staging, pull-request, and merge-request jobs never pass `--prune`.

9. **Publish the inflight id record from the staging job.** The generated staging deploy job (`deploy_staging`, `opentide deploy --strategy PREVIEW` on a pull or merge request) MUST, before its dry run and deploy, overlay `.opentide/states/deployment/`, `.opentide/inflight/deployment/`, and the name-keyed state and inflight directories from the default-branch tip, as requirement 2 does. After its deploy, whenever the deploy started (requirement 3's conditions), it MUST commit the changes under `.opentide/inflight/deployment/`, `.opentide/inflight/sysdig-falco/`, and `.opentide/inflight/splunk-macros/`, and nothing else, with `[skip ci]`, and push them to the default branch as the `inflight_shards` job pushes shards: rebase and retry on a rejected push; on a rebase conflict, replay this run's delta per binding and change onto the tip's records (`opentide deploy replay-state`, merging change lists as [Concurrency](#concurrency) says). Requirements 6 and 7 apply to it. The job needs write access to the repository (GitHub `contents: write`, and `pull-requests: read`), keeps its single queued lock, and runs only for changes from the repository itself ([Forks and the job's write access](#forks-and-the-jobs-write-access)). A push refused for another reason than a moved branch is `staging_record_unpublished`; an ignored `.opentide/inflight/` is `inflight_record_ignored`. The deploy itself is not undone: its rules are found again by marker on the next run. It never commits `.opentide/states/`.
10. **Retire closed changes' staging copies.** Where the staging job is generated, setup MUST generate a `staging_cleanup` job that runs `opentide deploy retire-staging` ([Closed without merging](#closed-without-merging)) with the staging environment's credentials and publishes the record as requirement 9 does: on GitHub Actions on `pull_request` of type `closed` when the pull request was not merged (`--closed-unmerged` its number), and on a schedule; on GitLab CI and Azure Pipelines on a schedule, asking the forge which recorded changes closed without merging. The other jobs of the workflow MUST NOT run on the `closed` event.

Staging, pull-request, and merge-request deploy jobs never commit `.opentide/states/`. They create on every platform that adopts, and publish what they create in the inflight id record (requirement 9); [row 6](#deploy-decisions) refuses only the creates of a platform that does not adopt.

### Other surfaces

| Surface | Requirement |
|---------|-------------|
| `opentide validate` | Reports `external_id_in_rule` from the schema check and suppresses the generic unknown-key error for the same field. Full-workspace validation validates every `*.json` file under `.opentide/states/deployment/`, orphan shards included. A missing shard is not an error. See [validation.md](validation.md). |
| MCP `deploy_rule` | Resets the deployment outcome flags before it runs. Reports `status: failed` with the error when the deployment outcome failed. |
| Status and reporting (CLI, MCP, exports) | Read ids from deployment state only, never from YAML. An unreadable shard is reported with its code. |

### Diagnostics

The complete catalogue. `yaml_parse` and `invalid_uuid` are the existing generic codes, used by migration.

| Code | Level | Raised by | Meaning and required behaviour |
|------|-------|-----------|--------------------------------|
| `external_id_in_rule` | error | validate, deploy | A legacy key at the root of any platform block. The rule is refused on every path before any client is built or HTTP call made. |
| `exclusion_state_unreadable` | warning; error in the hygiene job | deploy, `exclusions hygiene` | A file of the [applied exclusions state](#applied-exclusions-state) does not read, or its name is not its `object_uuid`. The deploy goes on and replaces it. |
| `external_id_missing` | warning | deploy | `DELETION` or `DISABLEMENT` with no binding for the tenant, or `DISABLEMENT` of a binding whose remote rule is gone with no marker match ([row 3b](#deploy-decisions): the stale binding is removed). No HTTP beyond the lookup on a platform that adopts. Sets `DEPLOYMENT_WARNING_RAISED`; does not fail the run. The message states that nothing is known to exist on that tenant and that a remote copy, if any, must be removed by hand. |
| `external_id_shape` | error | migrate-state | Invalid tenant or id shape on a legacy key. That rule and its shard are untouched. |
| `external_id_conflict` | error | migrate-state | The same tenant bound twice, or bound to a different id than the shard holds. That rule is untouched. |
| `external_id_unused` | warning | migrate-state | A legacy key removed from a platform that is not state-backed, and not stored. Carries platform, tenant, value, and file. |
| `deployment_state_ignored` | error before a create; warning for an update or delete with a usable binding; error in migrate-state | deploy, migrate-state | Git ignores `.opentide/states/deployment/`. |
| `deployment_state_unpersisted` | error | deploy | A create in a run that cannot persist state, on a platform that does not adopt (a deployer plugin). Refused before any HTTP call. |
| `<platform>_rule_adopted` | log record at `WARNING` | deploy | A rule with no binding was found on the tenant by its marker and adopted; its id is recorded as a create's. Does not set `DEPLOYMENT_WARNING_RAISED`. Names platform, tenant, id, and rule uuid. |
| `<platform>_rule_duplicated` | error | deploy | Several remote rules carry the rule's marker. Every id is named; nothing is written. |
| `<platform>_rule_lookup_failed` | error | deploy | The lookup by marker failed. Nothing is written; no create is sent. |
| `staging_retired` | log record | retire-staging | A binding no open or merged change holds, or a `displaced` or `duplicates` entry, was deleted on its tenant and removed from the record, or left after the ownership check failed (named as left, the binding removed), or left because the platform cannot yet make the ownership check (named as left, reason `ownership check not available`, the entry kept; exit 0), or because production has not finished replacing the rule on that tenant (Sysdig; named as left, the entry kept; exit 0). |
| `staging_retire_failed` | error | retire-staging | The delete of a closed change's staging copy (or of a fold duplicate) failed; the binding stays in the record for the next run. |
| `staging_tip_unread` | error | retire-staging | The checkout's `HEAD` is not the commit at `refs/remotes/origin/<default branch>`, so its shards, records, and rules cannot be trusted as the fetched tip. Exit 1; nothing deleted. |
| `change_forge_unknown` | error | retire-staging | A change was named closed without merging, but its forge cannot be told (no CI forge, no `--forge`). Exit 1; nothing deleted. |
| `change_merged` | error | retire-staging | A change named closed without merging (`--closed-unmerged`, or `closed` in `--change-states`) is marked merged by the CI event, or answered `merged` by the `--change-states` file: a merged change is never retired as closed. Exit 1; nothing read or sent. |
| `change_open` | error | retire-staging | A change named with `--closed-unmerged` is answered `open` by the `--change-states` file. Exit 1; nothing read or sent. |
| `deployment_state_shard_kept` | warning | deploy | A run that cannot persist state left a rule the shard binds in place: a `DELETION` it did not send, the old rule of a replacement, or a Falco definition or search macro that left its file. The production run after merge retires it (for a Sysdig rename, once the fold has moved the record's binding, with its `replaces`, into the shard). Names platform, tenant, id, and rule uuid. |
| `staging_record_unpublished` | error | staging job, `staging_cleanup` | The record could not be pushed to the default branch for a reason other than a moved branch (branch protection, no contents write). Names the paths and the remedy. |
| `inflight_record_ignored` | error | staging job, `staging_cleanup` | Git ignores `.opentide/inflight/`, so the record cannot be published. |
| `deployment_state_write_failed` | error | deploy | The vendor created or deleted the rule but the shard could not be updated. Includes the id. No rollback. |
| `deployment_state_uuid_mismatch` | error | validate, deploy, migrate-state | Filename and `object_uuid` disagree or are not lowercase canonical, or two shard files canonicalise to the same uuid. Fail closed: no create for that rule. |
| `deployment_state_platform` | error | validate, deploy, migrate-state | The shard names a platform that is not state-backed, or an inflight id record names a platform outside the fourteen it takes. |
| `deployment_state_shape` | error | validate, deploy, migrate-state | The shard is unreadable or violates `deployment.state::1.0`, a [Sysdig Falco definitions state](#sysdig-falco-definitions-state) file is unreadable or violates `sysdig.falco.state::1.0`, or an [inflight id record](#inflight-id-record) is unreadable or violates `inflight.deployment::1.0`. |
| `change_states_invalid` | error | deploy | The `--change-states` file cannot be read, is not JSON, or breaks a rule of [Forge answers](#forge-answers---change-states): an unknown forge key, a change number that is not plain decimal digits from 1, a state other than `merged`, `open`, `closed`, or a key written twice. Exit 1 before anything is folded or sent. The message names the key and the fault. |
| `inflight_fold_failed` | error | deploy (fold) | A record, or its rule's shard, could not be read or parsed, or a write of its fold failed. The record is left as it was; the rule fails on every state-backed platform and tenant with this code; the run exits 1 even if it deploys nothing. Listed under `--json` `data.inflight_fold_failed`: `{object_uuid, code, message}` for an inflight id record, `{record, code, message}` (workspace-relative path, `/` separators) for a name-keyed record. |
| `derived_address_tip_unread` | warning | deploy (pull-request run) | The default-branch tip's rules or its `.opentide/configurations` could not be read, or a rule at the tip could not be routed, so the run cannot tell which derived addresses production deploys: it records no derived address on any tenant that accepts `RELEASE` (a `PREVIEW`-only tenant still records). Reported once per run. |
| `derived_address_production_unread` | warning | deploy (fold) | The workspace being pushed cannot be routed (a rule whose status maps to no strategy, or a modifier error), so the fold cannot tell which derived addresses production deploys: every merged derived binding is dropped as production's (its staging copy may be left on the tenant; production is never touched). Reported once per run, with the reason. |
| `sysdig_production_name_unread` | warning | deploy (fold) | The rule of a merged Sysdig binding cannot be read from the workspace being pushed (its status maps to no strategy, a modifier error, a block its model refuses, or a rule file or rules folder that does not read), so the fold cannot tell whether production deploys the binding's name. It keeps the shard's binding, and the record's with its changes; the reason is in `detail` ([On merge](#on-merge-fold)) |
| `inflight_folded` | log record (info) | deploy (fold) | One fold outcome: `object_uuid`, `platform`, `tenant`, `outcome` (`moved`, `confirmed`, `dropped`, `abandoned`, `displaced`, `duplicate`). |
| `inflight_displaced` | log record (warning) | deploy (fold) | The fold displaced a shard binding into the record's `displaced`; names the former id. Does not set `DEPLOYMENT_WARNING_RAISED`. |
| `inflight_duplicate` | log record (warning) | deploy (fold) | A version-merged binding met a different shard id, a merged Sysdig binding is not a rule production deploys under its name and kind, or a derived address on a tenant that accepts `RELEASE` is not one the tip deploys there; the record's id or address was kept under `duplicates`. Does not set `DEPLOYMENT_WARNING_RAISED`. |
| `deployment_state_conflict` | CI replay diagnostic | production write-back, staging record publish, retire-staging | The same binding changed concurrently: in a shard, or in an inflight record (two different ids for one platform and tenant). This run's binding is kept, the other is printed (and, in a record, moved to `duplicates`), the state is published, and the job fails. |
| `yaml_parse` | error | migrate-state | The rule file is not parseable YAML. That rule is untouched. |
| `invalid_uuid` | error | migrate-state | The rule has no valid `metadata.uuid`, so no shard can be named. That rule is untouched. |

### Exit semantics

| Command | Exit 0 | Exit 1 |
|---------|--------|--------|
| `opentide deploy` | Every selected rule deployed, or reported warnings only (`external_id_missing`, `deployment_state_ignored` on an update or delete; the fold's `inflight_displaced` and `inflight_duplicate` log records; `derived_address_tip_unread`, `derived_address_production_unread`, `sysdig_production_name_unread`); retirable rules reported without `--prune`; retirements `skipped`. | Any selected rule reported an error-level code above, a `--prune` retirement failed, `change_states_invalid`, or any record reported `inflight_fold_failed` (even when its rule is not deployed). Deploy continues with independent rules first. |
| `opentide deploy retire-staging` | Every closed change's entries were deleted or left (`staging_retired`), including a run where every entry is left because its platform cannot yet make the ownership check. | `staging_retire_failed`, `staging_tip_unread`, `change_forge_unknown`, `change_merged`, `change_open`, or an invalid `--change-states` file (`change_states_invalid`). |
| `opentide deploy migrate-state` | Successful migration, a clean idempotent run (no legacy keys, shards in place), or `external_id_unused` warnings only. | Any rule failed, or deployment state is ignored. |
| Production write-back | Everything committed and pushed, or nothing to commit. | Rule files left out, `deployment_state_conflict`, or a terminal failure of [requirement 6](#continuous-integration). |

## Relationships

- [RFC 0010](../rfcs/0010-deployment-external-ids.md) — accepted proposal
- [RFC 0041](../rfcs/0041-pull-request-staging.md) — pull-request staging: adoption and the inflight id record
- [platforms/index.md](platforms/index.md) — platform blocks carry no external ids
- [platforms/sentinel-one-1.0.md](platforms/sentinel-one-1.0.md), [platforms/crowdstrike-1.0.md](platforms/crowdstrike-1.0.md) — state-backed deploy tables
- [platforms/microsoft-defender-1.0.md](platforms/microsoft-defender-1.0.md) — addressed by `metadata.uuid`, no shard
- [deployment.md](deployment.md) — status strategies
- [validation.md](validation.md) — `external_id_in_rule` and shard validation
- [workspace.md](workspace.md) — `.opentide/states/deployment/` and the production write-back
- [sharing.md](sharing.md) — the other occupant of `.opentide/states/`
- [drift.md](drift.md) — a read-only consumer of bindings and of the Sysdig Falco state files
- [RFC 0007](../rfcs/0007-elastic-security-platform.md) — Elastic identity by `metadata.uuid`

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Shard directory | `.opentide/states/deployment/` | None |
| Create in CI outside a release run on a push | Adopt by marker, then create; the binding goes to the inflight id record in a pull or merge request run. Refused (`deployment_state_unpersisted`) only on a platform that does not adopt | `opentide deploy --persist-state-externally` (record in the shard) |
| Inflight id record | `.opentide/inflight/deployment/<uuid>.json`, published by the staging job | None |
| Setup ignore line | `.opentide/states/sharing.jsonl` | Client `.gitignore`, which MUST NOT ignore `.opentide/states/deployment/` |
| Orphan shards | Retained and reported by `deploy` (`retirable`) | `opentide deploy --prune` on a `RELEASE` run, or by hand |

There is no configuration key for this spec.

## Examples

A rule bound on every state-backed platform (the HarfangLab binding is a YARA file's), `.opentide/states/deployment/00000000-0000-4000-8003-000000000010.json`:

```json
{
  "object_uuid": "00000000-0000-4000-8003-000000000010",
  "platforms": {
    "bitdefender": {
      "gravityzone-eu": "6372b7a3897aaa77ee021642"
    },
    "crowdstrike": {
      "falcon-prod": "c5e1b2a0e4c84f0a9d3b7e6a1c8f0d22"
    },
    "datadog": {
      "datadog-eu": "q7x-2mf-k9d"
    },
    "exabeam": {
      "exabeam-eu": "016dbc1d-a727-43df-a143-9546dcc81a5a"
    },
    "google_secops": {
      "secops-eu": "ru_cfc80c6b-f918-42ed-8d5c-9518c13586c1"
    },
    "graylog": {
      "graylog-prod": "65f1c0de2a3b4c5d6e7f8091"
    },
    "harfanglab": {
      "hl-eu": "yara-file-a1"
    },
    "sentinel_one": {
      "s1-prod": "4242"
    },
    "sysdig": {
      "sysdig-eu3": {
        "id": "20482",
        "name": "Terminal shell in container (opentide)",
        "policies": [
          103
        ]
      }
    }
  },
  "schema": "deployment.state::1.0"
}
```

A rule `migrate-state` must fix. Validate and deploy refuse it with `external_id_in_rule`:

```yaml
configurations:
  sentinel_one:
    rule_id::Contoso: 4242
    enabled: true
    schema: platform::sentinel_one::1.0
```

After migration the `rule_id::Contoso` line is gone, the rest of the file is byte-identical, and the shard holds `"sentinel_one": {"Contoso": "4242"}`.

Fixtures: [fixtures/deployment/valid/](../fixtures/deployment/valid/) and [fixtures/deployment/invalid/](../fixtures/deployment/invalid/), checked by `scripts/deployment_state_fixtures.py`.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.30 | 2026-12-22 | Erratum, `opentide deploy retire-staging`: `change_open` (error, exit 1, nothing read or sent) when the `--change-states` file answers `open` for a change named with `--closed-unmerged`; a `merged` answer for such a change is `change_merged`. Added to the retire-staging Exit semantics row. |
| 1.31 | 2026-12-23 | Erratum: Graylog's listing is read until the distinct definitions reach the largest `pagination.total`, not the answer's top-level `total`, which 6.3.5 answers as `0` ([graylog-1.0](platforms/graylog-1.0.md#pull-request-staging) 1.8, [opentide#4417](https://github.com/opentidehq/opentide/issues/4417)). |
| 1.32 | 2026-12-23 | [Git policy](#git-policy): `.opentide/inflight/` stays its own root and MUST NOT move under `.opentide/states/`, with the reason. This settles [specifications#31](https://github.com/opentidehq/specifications/issues/31), which RFC 0010 deferred: since [RFC 0041](../rfcs/0041-pull-request-staging.md), the root also marks what pull and merge request jobs may commit. No path changes. |
| 1.33 | 2026-12-23 | Erratum, [production reads the records for ownership](#name-keyed-state-in-pull-requests) ([opentidehq/opentide#4383](https://github.com/opentidehq/opentide/issues/4383)): an entry a record names is the workspace's for a change not known to be closed (open, merged as the forge answers or a stored `merged: true`, or not asked about, since production is often not told the change states and a change item has no version); an entry whose listed changes the forge reports all closed is `retire-staging`'s, and production fails `*_name_taken` on it. Worded as in sysdig-falco 1.3 and splunk-macros 1.2. |
| 1.34 | 2026-12-23 | Erratum, [a record that cannot be folded](#a-record-that-cannot-be-folded) ([opentidehq/opentide#4383](https://github.com/opentidehq/opentide/issues/4383), #4474): `--json` `data.inflight_fold_failed` lists an inflight id record as `{object_uuid, code, message}` and a name-keyed record (Sysdig Falco or Splunk macros `<tenant>.json`), which has no rule uuid, as `{record, code, message}`, `record` its workspace-relative path with `/` separators; an entry carries one key or the other. |
| 1.35 | 2026-12-23 | Erratum, [deploy decisions](#deploy-decisions) row 3c ([opentidehq/opentide#4341](https://github.com/opentidehq/opentide/issues/4341)): a `DISABLEMENT` that would be a replacement (a Sysdig rule renamed while disabled) in a run that cannot persist state creates nothing; after the name check it sends no write, records nothing, and leaves the shard's rule in its policies with `deployment_state_shard_kept`. As in sysdig 1.26. |
| 1.36 | 2026-12-23 | Erratum, row 3b and [Adoption](#adoption) ([opentide#4507](https://github.com/opentidehq/opentide/issues/4507)): a recorded id answered not found counts as gone only when the listing does not hold it, on every platform that adopts, as HarfangLab already asked. A listing that still holds the id is `<platform>_rule_lookup_failed` with the binding kept: a create or an adoption would have left a second rule beside the live one. No schema change. |
| 1.39 | 2026-12-23 | Erratum, [Inflight id record](#inflight-id-record) ([opentide#4575](https://github.com/opentidehq/opentide/issues/4575)): a Sysdig rule a pull-request run stops binding and leaves on the tenant goes to `duplicates`, not one it deleted or found gone; a later run of the same rule, production's included, takes it back (by its marker, or a tuning by the list), so an unconfirmed rename no longer fails `sysdig_rule_name_taken`; and a run that deleted a rule a `PREVIEW`-only tenant's shard still binds keeps `replaces` in the record while the shard binds it, as one that found a tuning gone does. The fold never displaces a rule production took back, and retire keeps one it is about to. A rename again of a rule another open change also lists is not made (`sysdig_rule_shared`). The rule a binding the fold removes was replacing is listed under `duplicates` when nothing else names it. Beside a shard that binds another rule, the `RELEASE`-tenant guard protects a Sysdig record binding only by its name and kind, and a rule it leaves goes to `duplicates`. A run that goes by the shard's rule takes its change off an older record binding. As in sysdig 1.29. No schema change. |
| 1.38 | 2026-12-23 | Erratum, [deploy decisions](#deploy-decisions) row 3c ([opentidehq/opentide#4534](https://github.com/opentidehq/opentide/issues/4534)): a Sysdig block renamed back to the shard rule's name in a run that cannot persist state takes the shard's rule again and retires the record's own rule, which the row does not protect; a record binding another open change also lists is left, and only this change leaves its list. As in sysdig 1.28. |
| 1.40 | 2026-12-23 | Erratum, [name-keyed state in pull requests](#name-keyed-state-in-pull-requests) ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)): an entry the `RELEASE`-tenant guard leaves is handed to production (retire keeps the record entry with its closed changes), and production takes an entry whose changes are all closed when it deploys the key on that tenant. Before, retire forgot the entry and every production deploy failed `*_name_taken`. As in sysdig-falco 1.4 and splunk-macros 1.3.. A deploy reads the records only for keys its file defines, so the all-closed refusal now describes only the planning view (`validate`, drift) (opentidehq/opentide#4584). |
| 1.43 | 2026-12-23 | Erratum, [deploy decisions](#deploy-decisions) row 3c ([opentidehq/opentide#4603](https://github.com/opentidehq/opentide/issues/4603)): the rule a shard's Sysdig binding still `replaces` is the shard's as the one it binds is. A run that cannot persist state never deletes it, also when the inflight id record binds it: with production's rename unfinished, a pull request that deployed the old name and then the new one deleted it. The [fold](#on-merge-fold) lists the rule a binding it overwrites was replacing, which nothing named after a merge, and while production's own replacement is unfinished, neither a run that cannot persist state (its `--prune` included) nor `staging_cleanup` deletes any Sysdig rule the record holds for that rule and tenant. As in sysdig 1.31. No schema change. |
| 1.44 | 2026-12-23 | Erratum, [On merge (fold)](#on-merge-fold) ([opentidehq/opentide#4614](https://github.com/opentidehq/opentide/issues/4614)): when the fold cannot read the rule of a merged Sysdig binding, the binding stays in the record with all its changes, none newly marked `merged`, for the next push to decide, and a rule file or a rules folder that does not read counts as such. Before, the merged change left the list while another open change held the binding, and a tuning's rename then failed `sysdig_rule_name_taken` until that change closed. No schema change. |
| 1.41 | 2026-12-23 | Erratum, [On merge (fold)](#on-merge-fold) ([opentidehq/opentide#4590](https://github.com/opentidehq/opentide/issues/4590)): a merged Sysdig binding replaces the shard's only when the pushed workspace deploys the rule under the binding's name and kind. A change that took its rename back and merged for its other changes had moved production's id to the dropped rename's rule, after which a later pull request run could delete the rule production runs. The copy goes to `duplicates` instead. New warning `sysdig_production_name_unread`. No schema change. |
| 1.42 | 2026-12-23 | Erratum to 1.41, [On merge (fold)](#on-merge-fold) ([opentidehq/opentide#4590](https://github.com/opentidehq/opentide/issues/4590)): the name of a merged Sysdig binding is compared under the status `[promotion]` moves the rule to, and routed under that status too. The fold runs before the promotion, so a rename merged at a staging status counted as not production's. A binding production does not deploy stays in the record while a change that did not merge still holds it, instead of going to `duplicates`, where the cleanup would delete that change's staging copy. No schema change. |
| 1.45 | 2026-12-23 | Erratum, [tenants of one backend](#tenants-of-one-backend) ([opentidehq/opentide#4606](https://github.com/opentidehq/opentide/issues/4606)): a `PREVIEW`-only tenant of the backend that another configured tenant deploys production to is production's for every guard of a run that cannot persist state and of `retire-staging`, by a backend key per platform; a key that does not tell counts as the same backend. Before, each guard read one tenant's strategies, so a pull request or a staging cleanup could delete production's rule through the other tenant. |
| 1.46 | 2026-12-23 | Errata. [Name-keyed state in pull requests](#name-keyed-state-in-pull-requests) ([opentidehq/opentide#4632](https://github.com/opentidehq/opentide/issues/4632)): on a tenant that is production's, a run that cannot persist state does not delete a Falco definition or search macro that left its file and that the state file names; before, a pull request with `RELEASE` deleted production's Falco append before the merge, and with `--retire-definitions` its bases and macros. [Tenants of one backend](#tenants-of-one-backend) ([opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)): a Falco definition, a search macro and a Sysdig tuning, which carry no marker, are bound across two tenants shown to reach one backend; before, each run failed `*_name_taken` on what the other tenant had deployed. No schema change. |
| 1.47 | 2026-12-24 | Errata. [Inflight id record](#inflight-id-record) ([opentidehq/opentide#4643](https://github.com/opentidehq/opentide/issues/4643)): a derived address counts as production's also under the status `[promotion]` moves the rule to. Before, a merge whose production run failed left the merged rule at its staging status, and the staging cleanup deleted the only copy of it. ([opentidehq/opentide#4645](https://github.com/opentidehq/opentide/issues/4645)): a rule whose status deletes it is not deployed by production, so a pull request's copy of it is recorded and its cleanup deletes it. [On merge (fold)](#on-merge-fold) ([opentidehq/opentide#4644](https://github.com/opentidehq/opentide/issues/4644)): a merged binding of a rule the pushed workspace does not hold for the tenant stays in the record, not in the empty shard slot, where only `--all --prune` deleted it; `staging_cleanup` [prunes it](#closed-without-merging) once the default-branch tip does not have the rule. [Who writes it](#inflight-id-record) ([opentidehq/opentide#4646](https://github.com/opentidehq/opentide/issues/4646)): a run that fails after it wrote the rule records what it wrote. No schema change. |
| 1.48 | 2026-12-24 | Erratum, [the `RELEASE`-tenant guard](#the-release-tenant-guard) ([opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)): on a state-backed platform other than Sysdig, a record binding beside another id the shard binds is not production's, and is deleted when its change closes. Before, a pull request that created again a rule deleted by hand, and then closed, left its version on the tenant with nothing naming it. [The ownership check](#the-ownership-check): an id the same record binds on another tenant of the backend, for a change not closed, is left. No schema change. |
| 1.49 | 2026-12-24 | Erratum, [Inflight id record](#inflight-id-record) ([opentidehq/opentide#4630](https://github.com/opentidehq/opentide/issues/4630)): a run that persists state takes the Sysdig tuning that the same rule's record binds, by its id, name and kind, as it adopts a rule by its marker. Before, a push that renamed a tuning to the name an open pull request's copy held failed `sysdig_rule_name_taken` until that pull request closed. [The `RELEASE`-tenant guard](#the-release-tenant-guard): a record binding that `replaces` the shard's rule is protected as any other beside the shard's is, when the tip deploys its name and kind. Before, a cleanup that ran between production's taking the rule and its shard reaching the default branch deleted the only copy. As in sysdig 1.34. No schema change. |
| 1.50 | 2026-12-24 | Erratum, [Inflight id record](#inflight-id-record) ([opentidehq/opentide#4702](https://github.com/opentidehq/opentide/issues/4702)): a run that persists state takes back a Sysdig rule its own rule's record lists under `displaced`, by id, name and kind, with or without the marker, as it takes one under `duplicates`; `staging_cleanup` keeps that entry while the tip deploys its name and kind. Before, a push that took a merged rename back failed `sysdig_rule_name_taken` until the next cleanup. |
| 1.29 | 2026-12-22 | Erratum, `opentide deploy retire-staging` (opentidehq/opentide#4404): its input is "closed without merging" (`--closed-unmerged <number>`, replacing `--change`, or `closed` in `--change-states`), and a merged change is never retired as closed; new errors `staging_tip_unread` (`HEAD` is not the fetched default-branch tip), `change_forge_unknown`, and `change_merged`, each exit 1 with nothing deleted; an Exit semantics row for retire-staging (a run that leaves every entry for want of an ownership check exits 0). |
| 1.28 | 2026-12-22 | Erratum: `derived_address_production_unread` (warning, the fold): when the workspace being pushed cannot be routed, every merged derived binding is dropped as production's, reported once with the reason; the staging copy may be left, production is never touched. Added to Exit semantics' warnings. |
| 1.27 | 2026-12-22 | Erratum, `opentide deploy retire-staging`: when a platform's connector cannot yet make the ownership check (no read by id or marker check), retire leaves the rule and keeps the record's entry, unlike a failed check, which removes the binding; it logs `staging_retired` as left with reason `ownership check not available` and exits 0; a later retire, once the platform has the check, deletes it. |
| 1.26 | 2026-12-22 | Erratum, derived addresses on a tenant that accepts `RELEASE` (from the review of opentidehq/opentide#4362): the tip index is the union of the addresses under the pull request's and the tip's configuration; when the tip (rules or `.opentide/configurations`) cannot be read or a tip rule cannot be routed, no derived address is recorded on such a tenant and `derived_address_tip_unread` (warning) is reported once, a `PREVIEW`-only tenant still recording; a pull-request run unbinds an address production now deploys; the fold's "the tip deploys that address" uses the strategies the push deploys; retire re-checks the tip before deleting any derived address. |
| 1.25 | 2026-12-22 | The fold's contract, as implemented in opentidehq/opentide#4314 (erratum to RFC 0041): [Forge answers](#forge-answers---change-states), the `opentide deploy --change-states FILE` JSON (`{forge: {number: merged\|open\|closed}}`, duplicate keys refused; an unnamed change falls back to the version check and never displaces; only `merged` displaces; an invalid file is `change_states_invalid`, exit 1, before anything is folded or sent); [Saving a fold](#saving-a-fold) (on a displacement the record, holding the displaced id, is written before the shard); [A record that cannot be folded](#a-record-that-cannot-be-folded) (`inflight_fold_failed`: the record left as it was, its rule refused on every tenant, exit 1 even with nothing to deploy); log records `inflight_folded`, `inflight_displaced`, `inflight_duplicate`. A pull-request run that binds a different derived address for a rule and tenant moves the record's former address to `duplicates`, which `schemas/inflight.deployment.1.0.schema.json` now takes for the six platforms that keep no id; "an address production does not deploy there" is decided against every rule at the default-branch tip. A Sysdig rename kept by row 3c is recorded as the new rule with `replaces` naming the shard's id; a run that cannot persist state reads that record binding over the shard's, the fold moves it into the shard without displacing, and an abandoned change's new rule is retired (opentidehq/opentide#4276). The `RELEASE`-tenant guard applies to derived-address `duplicates`, a rebound derived binding keeps only this run's change, and the fold drops a derived binding only when the tip deploys that address. The change-states file has a JSON Schema (`schemas/change-states.1.0.schema.json`). Schema id unchanged. |
| 1.24 | 2026-12-22 | `harfanglab` is state-backed for YARA files and adopts them by marker ([Adoption](#adoption)): the create answer's `id` under `platforms.harfanglab.<tenant>`; a Sigma rule keeps no state ([RFC 0042](../rfcs/0042-harfanglab-sources-and-yara-ids.md), [harfanglab-1.0](platforms/harfanglab-1.0.md) 1.18, [opentide#4194](https://github.com/opentidehq/opentide/issues/4194)). The shard JSON Schema maps `harfanglab` to `verbatimTenants`. Schema id unchanged. |
| 1.23 | 2026-12-22 | Erratum to 1.21, inflight id record: a record is valid when it holds at least one of a non-empty `platforms`, `displaced`, or `duplicates`; `platforms` and `changes` stay required (with the same keys) but may be empty objects, which is the state a fold leaves after moving the record's last binding into the shard while a `displaced` id waits for `staging_cleanup`. A record holding none of the three is deleted, not written. `schemas/inflight.deployment.1.0.schema.json` follows (empty `displaced` and `duplicates` maps, and empty per-platform maps inside them, are still refused); new fixtures `valid/00000000-0000-4000-8003-000000000043.json` (displaced only) and `invalid/all-empty.json`. The schema id stays `inflight.deployment::1.0`: no released opentide reads or writes it yet. |
| 1.22 | 2026-12-22 | Erratum to 1.21, row 3b: when the recorded id is gone and the lookup finds no match, `DELETION` counts as deleted and `DISABLEMENT` warns `external_id_missing`, and in both the stale binding is removed (the shard in a run that persists state; a record binding in a run that cannot, while row 3c leaves a shard binding on a tenant that accepts `RELEASE` untouched). 1.21 read as row 4's "no write", which kept a stale binding forever. No schema change. |
| 1.21 | 2026-12-21 | Pull-request staging on every platform ([RFC 0041](../rfcs/0041-pull-request-staging.md), [specifications#234](https://github.com/opentidehq/specifications/issues/234), opentidehq/opentide#4228, #4229). New requirement: every platform deploys to a staging tenant from a pull or merge request. [Adoption](#adoption): a rule with no binding is looked up by its opentide marker before a create, on every run; one match is adopted (`<platform>_rule_adopted`), several fail (`<platform>_rule_duplicated`), a failed lookup fails (`<platform>_rule_lookup_failed`) and never falls through to a create; this replaces "deploy MUST NOT rediscover an id by listing". [Deploy decisions](#deploy-decisions): rows 3b, 4, 4a, 7, 7b; row 6 (`deployment_state_unpersisted`) only for a platform that does not adopt. [Inflight id record](#inflight-id-record): `.opentide/inflight/deployment/<uuid>.json` (`inflight.deployment::1.0`), written by pull-request runs, published by the staging job (CI requirement 9), read after the shard, folded into the shard by the production job, and used by `opentide deploy retire-staging` (CI requirement 10) to delete a closed, unmerged change's staging copy; the six platforms that keep no id are recorded by their derived address for that cleanup. Name-keyed state records in `.opentide/inflight/sysdig-falco/` and `.opentide/inflight/splunk-macros/`. New JSON Schema `schemas/inflight.deployment.1.0.schema.json`; fixtures under `fixtures/inflight/deployment/`. Shards are unchanged. Schema id unchanged. Review round: retire never folds; fold covers every record, and a different shard id is displaced into the record's new `duplicates`, which `staging_cleanup` deletes. Second review round: the organising rule (the shard is the state of the tenants production deploys, the record the state of the tenants only `PREVIEW` reaches); change items gain `merged` (set by the fold) and lists are never empty; the [fold](#on-merge-fold) moves only a binding a merged change held on a tenant that accepts `RELEASE`, never a `PREVIEW`-only tenant's; retire deletes every binding no open or merged change holds, whatever the default branch holds, after [the ownership check](#the-ownership-check), reads the default-branch tip, and its schedule sweeps every record; lookups exclude ids under `duplicates`; row 3c only for shard bindings of tenants that accept `RELEASE`; production reads the name-keyed records for ownership. Third review round: [the `RELEASE`-tenant guard](#the-release-tenant-guard) (retire never deletes what the default-branch tip deploys on a tenant that accepts `RELEASE`); a failed ownership check leaves the rule (`staging_retired`, left); the fold's displaced shard bindings go to the new `displaced` key, retired without the marker requirement; without the forge a version-merged binding never displaces; production writes a name-keyed entry it bound into the state file; `staging_cleanup` holds the staging lock; row 3b in every run; new row 3c and requirement: a run that cannot persist state never deletes, unbinds or replaces a shard binding (`deployment_state_shard_kept`); one exact matching rule (case as written, last description line, a candidate bound to another rule excluded); listings end on the API's end marker or total; [Concurrency](#concurrency) and [Forks and the job's write access](#forks-and-the-jobs-write-access) sections (`staging_record_unpublished`); `.opentide/inflight/` MUST be committed (`inflight_record_ignored`); the push-without-`RELEASE` limitation; rows 7a and 7b in order. |
| 1.20 | 2026-12-18 | `opentide deploy migrate-state` moves the legacy ids of every platform that keeps ids in a shard (SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, Datadog), checked against the platform's id pattern, and drops only the keys of platforms that address rules without one, as the [Migration](#migration) steps and the platform registry have it; it moved SentinelOne and CrowdStrike only, so a Graylog `rule_id::<tenant>` was dropped and the next deploy created a second event definition ([opentide#4047](https://github.com/opentidehq/opentide/pull/4047), opentide#4024). Schema id unchanged. |
| 1.19 | 2026-12-17 | [Splunk search macros state](#splunk-search-macros-state): `.opentide/states/splunk-macros/<tenant>.json` (`splunk.macros.state::1.0`) records the Splunk macros opentide deployed to a tenant, keyed by (app, name, arity), with `owner`, `sharing` and an optional `updated` ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#deployment-state), [RFC 0033](../rfcs/0033-splunk-search-macros.md); opentidehq/opentide#3554). New JSON Schema `schemas/splunk.macros.state.1.0.schema.json`; fixtures under `fixtures/deployment/splunk-macros/`. [Drift](#drift) reads them. Additive: shards are unchanged. Schema id unchanged. |
| 1.18 | 2026-12-17 | CI requirement 1: GitLab's production job holds `resource_group: opentide-deploy`, shared with the staging deploy and a `PREVIEW` drift job, where a tenant accepts both strategies; GitHub's and Azure's locks stay per job, and `setup ci` warns on both ([workspace](workspace.md#tenants-that-accept-both-strategies) 1.15, [opentide#3680](https://github.com/opentidehq/opentide/issues/3680)). Schema id unchanged. |
| 1.17 | 2026-12-13 | [Drift](#drift): `opentide drift` reads bindings and the Sysdig Falco state files and never writes them; a missing binding is `not_deployed`; `drift fix` writes state only through the deploy it runs ([drift](drift.md), [RFC 0024](../rfcs/0024-drift-detection.md)). |
| 1.16 | 2026-12-11 | [Sysdig Falco definitions state](#sysdig-falco-definitions-state): `.opentide/states/sysdig-falco/<tenant>.json` (`sysdig.falco.state::1.0`) holds the Sysdig ids of a tenant's Falco macro and list entries, keyed by (kind, name, append), with an optional `version` ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#deployment-state), [RFC 0029](../rfcs/0029-falco-definitions.md); opentidehq/opentide#3457). New JSON Schema `schemas/sysdig.falco.state.1.0.schema.json`; fixtures under `fixtures/deployment/sysdig-falco/`. Additive: shards are unchanged. |
| 1.15 | 2026-12-11 | A Sysdig binding records whether its rule is a tuning (`tuning: true`) and whether the rule a replacement retires is one (`replaces_tuning: true`), so a delete, a prune, or a replacement's retire decides offline whether to leave policies, with no `GET` of the rule ([specifications#148](https://github.com/opentidehq/specifications/issues/148), [sysdig-1.1](platforms/sysdig-1.1.md#deployment-state) 1.8). Absent means false; `false` and a tuning with policies fail `deployment_state_shape`. The shard-format row for `sysdig` names `name` and `replaces_name`. The shard JSON Schema's `sysdigTenants` gains both keys. New valid fixture `00000000-0000-4000-8003-000000000012.json`; new invalid fixtures `sysdig-tuning-false.json` and `sysdig-tuning-policies.json`. Schema id unchanged. |
| 1.14 | 2026-12-11 | A Sysdig binding is only the object form: a bare decimal string, the form sysdig-1.0 described, fails `deployment_state_shape` and is no longer read as name and policies unknown. Sysdig deploy had no users, so no shard holds one ([sysdig-1.1](platforms/sysdig-1.1.md#deployment-state) 1.4). The shard JSON Schema's `sysdigTenants` drops its `decimalId` branch. New invalid fixture `sysdig-bare-id.json`. Schema id unchanged. |
| 1.13 | 2026-12-10 | A Sysdig binding is `{id, name, policies, replaces?, replaces_name?}`: the rule id, its deployed name, the policy ids deploy recorded, and the rule a replacement is retiring with its name ([sysdig-1.1](platforms/sysdig-1.1.md#deployment-state), [RFC 0028](../rfcs/0028-sysdig-live-tenant-corrections.md)). The bare id sysdig-1.0 wrote still reads, as name and policies unknown. The shard JSON Schema maps `sysdig` to `sysdigTenants`. Schema id unchanged. |
| 1.12 | 2026-12-04 | `datadog` is state-backed: the Datadog detection rule id, verbatim, under `platforms.datadog.<tenant>` ([datadog-1.0](platforms/datadog-1.0.md), [RFC 0022](../rfcs/0022-datadog-cloud-siem-platform.md)). The shard JSON Schema maps `datadog` to `verbatimTenants`. Schema id unchanged. |
| 1.11 | 2026-12-01 | The Microsoft Defender detection-rule `id` is `opentide-` and `metadata.uuid` ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md#rule-id) 1.2, [opentide#1886](https://github.com/opentidehq/opentide/issues/1886)). Still no shard. Schema id unchanged. |
| 1.10 | 2026-11-25 | Microsoft Defender for Endpoint (`defender_for_endpoint`) is removed and is no longer state-backed. Its replacement, [`microsoft_defender`](platforms/microsoft-defender-1.0.md), addresses the Defender rule by `metadata.uuid` and keeps no shard. The shard has no Defender key: a `defender_for_endpoint` entry now fails `deployment_state_platform`, and `migrate-state` stores only SentinelOne and CrowdStrike ids ([RFC 0021](../rfcs/0021-defender-graph-beta-detection-rules.md)). The shard JSON Schema drops `defender_for_endpoint`. Schema id unchanged. |
| 1.9 | 2026-11-24 | CI requirement 8: the generated production job passes `--prune` on its `RELEASE` dry run and deploy unless it was generated with `--no-prune`, which the file's header records (opentide#1855). Schema id unchanged. |
| 1.8 | 2026-11-24 | Orphan shards are reported by `deploy` and retired by `deploy --prune` on a `RELEASE` run ([deployment 1.4](deployment.md#retiring-deleted-rules), opentide#1713). Schema id unchanged. |
| 1.7 | 2026-11-12 | `google_secops` is state-backed: the Google SecOps rule id, `ru_` and a lower-case UUID, under `platforms.google_secops.<tenant>` ([google-secops-1.0](platforms/google-secops-1.0.md), [RFC 0019](../rfcs/0019-google-secops-yara-l.md)). The shard JSON Schema gains `secopsRuleTenants`. Schema id unchanged. |
| 1.6 | 2026-11-12 | `exabeam` is state-backed: the Exabeam correlation rule id, a lower-case canonical UUID, under `platforms.exabeam.<tenant>` ([exabeam-1.0](platforms/exabeam-1.0.md), [RFC 0018](../rfcs/0018-exabeam-platform.md)). The shard JSON Schema gains `uuidTenants`. Schema id unchanged. |
| 1.5 | 2026-11-11 | `graylog` is state-backed: the Graylog event definition id, 24 lower-case hex digits, under `platforms.graylog.<tenant>` ([graylog-1.0](platforms/graylog-1.0.md), [RFC 0017](../rfcs/0017-graylog-platform.md)). The shard JSON Schema maps `graylog` to `objectIdTenants`. Schema id unchanged. |
| 1.4 | 2026-11-10 | `bitdefender` is state-backed: the GravityZone custom rule id, 24 lower-case hex digits, under `platforms.bitdefender.<tenant>` ([bitdefender-1.0](platforms/bitdefender-1.0.md), [RFC 0016](../rfcs/0016-bitdefender-gravityzone-platform.md)). The shard JSON Schema gains `objectIdTenants`. Schema id unchanged. |
| 1.3 | 2026-11-02 | `sysdig` is state-backed: the Sysdig rule id is a canonical decimal string under `platforms.sysdig.<tenant>` ([sysdig-1.0](platforms/sysdig-1.0.md), [RFC 0014](../rfcs/0014-sysdig-falco-platform.md)). `schema_id` stays `deployment.state::1.0`. |
| 1.2 | 2026-10-20 | A run that cannot persist state is defined by its run strategies, not a deployment plan: any CI run but a `RELEASE` run on a push. opentide 0.17.0 removed deployment plans; the generated jobs keep the same behaviour. |
| 1.1 | 2026-10-16 | CI requirement 1: no GitHub Actions `concurrency` group on the production job, which would cancel a pending diff-scoped deploy ([specifications#43](https://github.com/opentidehq/specifications/issues/43)). |
| 1.0 | 2026-10-16 | Initial normative deployment-state contract from accepted [RFC 0010](../rfcs/0010-deployment-external-ids.md). |
| 1.37 | 2026-12-23 | [Applied exclusions state](#applied-exclusions-state): `.opentide/states/exclusions/<uuid>.json`, written and replayed with the shards but never refusing a deploy; `exclusion_state_unreadable` ([exclusions](exclusions.md) 1.0, [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)). |
