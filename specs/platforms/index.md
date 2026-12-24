---
spec: platforms
version: "1.34"
schema_id: null
status: normative
supersedes: null
---

# Platforms

## Summary

opentide ships fourteen detection platform integrations. Each platform has bundled TOML configuration, a deployer, an optional query validator, and a typed rule block: under `configurations.<platform>` in a `rule::1.x` document, and under `rule.detection.<platform>` in a [`rule::2.0`](../objects/rule-2.0.md) one.

The block's schema identifier is `platform::<identifier>::<revision>`. This page is the capability matrix and the shared block. The field contract for each block is its own spec:

| Identifier | Schema | Spec |
|------------|--------|------|
| `sentinel` | `platform::sentinel::1.0` | [sentinel-1.0.md](sentinel-1.0.md) |
| `microsoft_defender` | `platform::microsoft_defender::1.0` | [microsoft-defender-1.0.md](microsoft-defender-1.0.md) |
| `splunk` | `platform::splunk::1.0` (default), `platform::splunk::2.0` | [splunk-1.0.md](splunk-1.0.md), [splunk-2.0.md](splunk-2.0.md) |
| `sentinel_one` | `platform::sentinel_one::1.0` | [sentinel-one-1.0.md](sentinel-one-1.0.md) |
| `carbon_black_cloud` | `platform::carbon_black_cloud::1.0` | [carbon-black-cloud-1.0.md](carbon-black-cloud-1.0.md) |
| `crowdstrike` | `platform::crowdstrike::1.0` | [crowdstrike-1.0.md](crowdstrike-1.0.md) |
| `harfanglab` | `platform::harfanglab::1.0` | [harfanglab-1.0.md](harfanglab-1.0.md) |
| `elastic` | `platform::elastic::1.0` | [elastic-1.0.md](elastic-1.0.md) |
| `sysdig` | `platform::sysdig::1.1` | [sysdig-1.1.md](sysdig-1.1.md) (replaces [sysdig-1.0.md](sysdig-1.0.md), deprecated) |
| `bitdefender` | `platform::bitdefender::1.0` | [bitdefender-1.0.md](bitdefender-1.0.md) |
| `graylog` | `platform::graylog::1.0` | [graylog-1.0.md](graylog-1.0.md) |
| `exabeam` | `platform::exabeam::1.0` | [exabeam-1.0.md](exabeam-1.0.md) |
| `google_secops` | `platform::google_secops::1.0` | [google-secops-1.0.md](google-secops-1.0.md) |
| `datadog` | `platform::datadog::1.0` | [datadog-1.0.md](datadog-1.0.md) |

Splunk has two live revisions. A block with no `schema` is the default one, 1.0, and `schema: platform::splunk::2.0` selects the second ([versioning](../versioning.md#platform-block-revisions)).

These specs describe the blocks as the engine accepts them today, including every optional key. Generated JSON Schema is a build artifact. Where it disagrees with this page or a platform spec, the spec wins. opentide's usage and SDK pages link here. They do not restate the keys. Change a field here first; the implementation follows.

## Requirements

- Platform identifiers MUST use the keys in the capability matrix (snake_case).
- A platform MUST be marked `enabled: true` in merged configuration to appear in `enabled_systems()`.
- A platform's `drift` capability MUST be `yes` only once its read-back and parity fixtures have landed and its deploy defects are fixed ([drift](../drift.md#deploy-defects)).
- A platform's `backtest` capability MUST be other than `no` only once its backtester, its recorded vendor answers and its semantics fixtures have landed ([backtest](../backtest.md#platforms)). It then names the fidelity the platform delivers: `native`, `replayed` or `estimated`.
- Deploy and validate capabilities MUST be reported honestly. A platform without a query validator MUST NOT claim query validation support.
- CrowdStrike, Sysdig, and Bitdefender MUST NOT advertise query validation (`can_validate: false`), which is the tenant check. CrowdStrike's CQL ([crowdstrike-1.0](crowdstrike-1.0.md#query-validation)), Sysdig's Falco condition ([sysdig-1.1](sysdig-1.1.md#query-validation)) and YARA, on Bitdefender and HarfangLab ([yara-1.0](../languages/yara-1.0.md)), are checked offline by `opentide validate`, which is not query validation. HarfangLab advertises it for its Sigma rules, and MUST NOT report a YARA file as checked on a tenant ([harfanglab-1.0](harfanglab-1.0.md#tenant-check-of-a-sigma-rule)).
- A typed block SHOULD set `schema` to `platform::<identifier>::1.0`, or, for Sysdig, `platform::sysdig::1.1` ([sysdig-1.1](sysdig-1.1.md#upgrade-from-10)). A Splunk block MUST set `platform::splunk::2.0` to use that revision, and MUST NOT carry any identifier but the two of Splunk. Implementations MUST accept a missing `schema` and, on every platform but Splunk, MUST accept a legacy identifier (`sentinel::2.4`, `carbon_black_cloud::3.0`, and the same shape for the other platforms). Except on Splunk, the identifier is not a closed enum.
- Unknown keys on a block MUST fail static validation. The model forbids them.
- A block MUST NOT carry a vendor-assigned external id. `rule_id`, `rule_id_bundle`, and `rule_id::<tenant>` at the root of any block, on every platform, MUST fail with `external_id_in_rule` ([External rule ids](#external-rule-ids)).
- Registry load is stricter or looser depending on the platform. Microsoft Defender, Splunk, Carbon Black, Elastic, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, and Datadog pass leftover keys on the block into the model, so an unknown key at the block root fails load as well. Sentinel, SentinelOne, CrowdStrike, and HarfangLab drop keys the loader does not map, so those keys pass load and fail `opentide validate`. Defender's `quarantine_files` alias is mapped before that check.
- In every field table, **optional** means the key may be omitted at static validation. A later sentence in that platform spec names the keys deploy or registry load still require.
- `query`, where the platform spec marks it required, MUST be a string and MUST NOT be empty or whitespace.
- Static validation (`opentide validate`) MUST enforce the **Required** column of each platform spec. It MUST NOT require a field only because generated JSON Schema lists it.
- A successful deploy MUST also satisfy that platform spec's **Deploy** section. Those checks are not static-validation failures.

<Callout type="info">
**Three checks, three bars.** Static validation parses the YAML with the platform model. Registry load parses it again through the platform loader before a rule can be deployed. Deploy then applies vendor constraints (a Sentinel rule with no `grouping` validates and fails at deploy). Each platform spec separates those bars. A field marked optional is optional for `opentide validate`.
</Callout>

## Definition

### Platform capability matrix

| Identifier | Display name | Deploy | Query validate | Drift | Detection language | Schema spec | Backtest | Exclusions |
|------------|--------------|--------|----------------|-------|--------------------|-------------|----------|------------|
| `sentinel` | Microsoft Sentinel | yes* | yes | no | KQL | [sentinel-1.0](sentinel-1.0.md) | replayed | inline |
| `microsoft_defender` | Microsoft Defender | yes* | yes | no | KQL | [microsoft-defender-1.0](microsoft-defender-1.0.md) | replayed | inline |
| `splunk` | Splunk | yes | yes | no | SPL | [splunk-1.0](splunk-1.0.md), [splunk-2.0](splunk-2.0.md) | replayed | inline |
| `sentinel_one` | SentinelOne | yes* | yes° | no | S1QL 2.0 ([s1ql-1.0](../languages/s1ql-1.0.md)) | [sentinel-one-1.0](sentinel-one-1.0.md) | estimated | inline |
| `carbon_black_cloud` | VMware Carbon Black Cloud | yes | yes | no | Lucene (process search) | [carbon-black-cloud-1.0](carbon-black-cloud-1.0.md) | estimated | inline |
| `crowdstrike` | CrowdStrike Falcon | yes* | **no**⁂ | no | CQL (CrowdStrike Query Language) | [crowdstrike-1.0](crowdstrike-1.0.md) | replayed | inline |
| `harfanglab` | HarfangLab | yes* | yes§ | no | Sigma or YARA | [harfanglab-1.0](harfanglab-1.0.md) | unsupported | inline (Sigma), unsupported (YARA) |
| `elastic` | Elastic Security | yes* | yes† | no | KQL, Lucene, EQL, or ES\|QL, chosen by the block's `type` and `language` | [elastic-1.0](elastic-1.0.md) | native | inline |
| `sysdig` | Sysdig Secure | yes* | **no**‡ | no | Falco condition | [sysdig-1.1](sysdig-1.1.md) | unsupported | native |
| `bitdefender` | Bitdefender GravityZone | yes* | **no**¶ | no | GravityZone criteria or YARA | [bitdefender-1.0](bitdefender-1.0.md) | unsupported | unsupported |
| `graylog` | Graylog | yes* | yes‖ | no | Graylog search syntax, with an aggregation condition | [graylog-1.0](graylog-1.0.md) | replayed | inline |
| `exabeam` | Exabeam New-Scale SIEM | yes* | yes‖‖ | no | Exabeam Query Language | [exabeam-1.0](exabeam-1.0.md) | replayed | inline |
| `google_secops` | Google Security Operations (SIEM) | yes* | yes†† | no | YARA-L 2.0 | [google-secops-1.0](google-secops-1.0.md) | native | inline |
| `datadog` | Datadog Cloud SIEM | yes* | yes‖‖‖ | no | Datadog search syntax | [datadog-1.0](datadog-1.0.md) | estimated (native with `native_jobs`) | inline |

**Backtest** names the fidelity each platform delivers ([backtest](../backtest.md#platforms)): every backtester, its recorded vendor answers and its semantics fixtures have landed. `native` for Elastic and Google SecOps, `replayed` for Sentinel, Microsoft Defender, Splunk, CrowdStrike, Graylog and Exabeam, `estimated` for SentinelOne, Carbon Black Cloud and Datadog (`native` for a tenant with `native_jobs`). HarfangLab, Sysdig and Bitdefender are `unsupported`: they have no backtester, and their rules are reported `unsupported`, never with a count.

**Exclusions** names how a platform realises an [exclusion](../exclusions.md#modes-per-platform): `inline` in the query or the rule's filters, `native` in the vendor's per-rule exception, or `unsupported`. The operators are in each platform spec.

**Drift** is `no` for every platform: no read-back is qualified yet. The read-backs of Microsoft Defender, Splunk, Elastic, Exabeam, CrowdStrike, HarfangLab, Graylog, Carbon Black Cloud, Google SecOps, Sysdig (its four kinds), SentinelOne, Sentinel, Datadog and Bitdefender are stated in their platform specs under Drift read-back and implemented but not qualified, because no tenant answer has been recorded: their fixtures are synthetic. The open deploy defects ([drift](../drift.md#deploy-defects)) are CrowdStrike's `start`/`end` (opentide#3580), Splunk's removed settings (opentide#3610) and Carbon Black Cloud's shared reports (opentide#3619). `yes` means [drift](../drift.md#platforms) reads rules of the platform back and compares them with the platform's [unchanged check](../drift.md#the-unchanged-check), whether or not its deploy reads before writing, with parity fixtures in `fixtures/drift/<platform>/` and its read-back stated in its platform spec, and the platform's known deploy defects are fixed. A platform without a read-back and parity fixtures reports its rules `unsupported`, never `in_sync`; one that has them is compared even while an open deploy defect keeps its capability `no`, and the defect's field is reported `drifted`.

\* Deploy requires a loaded deployer entry point and `enabled: true` in workspace configuration.

† Live only, through Kibana rule preview (`/api/detection_engine/rules/preview`) plus the Elasticsearch checks, against a tenant, for every language the block can carry. Elastic has no offline syntax check ([elastic-1.0](elastic-1.0.md#query-validation)).

‡ Sysdig Secure has no rule preview. The analysis engine checks the Falco condition offline in `opentide validate` and in editors ([sysdig-1.1](sysdig-1.1.md#query-validation)).

¶ GravityZone has no dry run in its API. `opentide validate` checks the block's constraints and criteria offline, and YARA against the [YARA language](../languages/yara-1.0.md) ([bitdefender-1.0](bitdefender-1.0.md#query-validation)).

‖ Live through `POST /api/search/validate` on Graylog 6.3 to 7.2, and offline with the engine's Graylog dialect ([graylog-1.0](graylog-1.0.md#query-validation)).

‖‖ The filter only, live through Exabeam Search (`POST /search/v2/events`, the last 15 minutes): Exabeam has no rule preview, so a sequence's condition, windows, and grouping are checked offline only. The analysis engine checks every query offline against the [Exabeam Query Language](../languages/exabeam-1.0.md) ([exabeam-1.0](exabeam-1.0.md#query-validation)).

†† Live through `verifyRuleText`, Google's compiler, which creates and runs nothing. The analysis engine also checks YARA-L offline against the [YARA-L language](../languages/yara-l-1.0.md) ([google-secops-1.0](google-secops-1.0.md#query-validation)).

‖‖‖ Live through the rule validation endpoint (`POST /api/v2/security_monitoring/rules/validation`), which checks the whole compiled rule and creates nothing, and a search through Logs Search. The analysis engine checks every query offline against the [Datadog search syntax](../languages/datadog-1.0.md) ([datadog-1.0](datadog-1.0.md#query-validation)).

° Live through a PowerQuery run (`POST /web/api/v2.1/dv/events/pq`) over the rule query as an initial filter, which approximates STAR rule creation, the authority. The analysis engine also checks every rule query offline against [S1QL 2.0](../languages/s1ql-1.0.md). A `system: sentinel_one` hunt is PowerQuery, checked offline under the `search` profile of the same language ([sentinel-one-1.0](sentinel-one-1.0.md#query-validation)).

§ Sigma rules only, live through a dry run of the rule's create (`POST SigmaRule/` with `dry_run: true`), which compiles the rule and stores nothing. A YARA file has no tenant check ([harfanglab-1.0](harfanglab-1.0.md#tenant-check-of-a-sigma-rule)). The analysis engine checks YARA offline against the [YARA language](../languages/yara-1.0.md) in `opentide validate` and in editors, and Sigma against the [Sigma language](../languages/sigma-1.0.md) under its `harfanglab` dialect.

⁂ No documented CrowdStrike API validates a correlation rule or its query without creating the rule or running a search. The analysis engine checks CQL offline in `opentide validate`, `opentide validate query` and editors ([crowdstrike-1.0](crowdstrike-1.0.md#query-validation)).

### Query validation platforms

`opentide validate query` supports:

`sentinel`, `microsoft_defender`, `splunk`, `sentinel_one`, `carbon_black_cloud`, `elastic`, `graylog`, `exabeam`, `google_secops`, `datadog`

and, for its Sigma rules alone, `harfanglab`.

This is the `--live` allowlist: a tenant check, `opentide validate query --live`. Without `--live`, `validate query` checks offline with the analysis engine, in each platform's language that the engine parses ([validation](../validation.md#query-validation)).

Excluded from `--live`: `crowdstrike`, `sysdig`, `bitdefender`, and a HarfangLab YARA file. Implementations MUST report `supported: false` for those three platforms with `--live` and MUST NOT invent a passing result. CrowdStrike CQL, HarfangLab and Bitdefender YARA, HarfangLab Sigma, and the Sysdig Falco condition are still checked offline.

### What a block must contain to validate

This is the static-validation bar. Deploy adds the constraints in each platform spec.

| Platform | Required when the block is present |
|----------|-------------------------------------|
| `sentinel` | `status`, `query`, `scheduling`, `alert` |
| `microsoft_defender` | `status`, `query` and `schedule` (with `frequency`). Every block also meets the [Microsoft Defender constraints](microsoft-defender-1.0.md#constraints) |
| `splunk` | `status` and `query`; for 2.0 also `schema`. Every 2.0 block also meets the [Splunk 2.0 constraints](splunk-2.0.md#constraints) |
| `sentinel_one` | `status`, `condition` (with `type`) |
| `carbon_black_cloud` | `status`, `query` |
| `crowdstrike` | `status`, `details` (with `trigger` and `outcome`), `schedule` (with `frequency` and `lookback`), `query` |
| `harfanglab` | `status`; no other platform field is required, and `maturity`, `confidence`, and `action` have defaults. At most one of `sigma` and `yara` (`harfanglab_rule_kind`). Deploy requires one of them. A Sigma rule's `name` is at most 100 characters (`harfanglab_sigma_name`). A `sigma` passes the [Sigma language](../languages/sigma-1.0.md) checks under its `harfanglab` dialect |
| `sysdig` | `status`, and `condition`, or `append_to_rule` with `condition` or `exceptions`. Every block also meets the [Sysdig constraints](sysdig-1.1.md#constraints) |
| `bitdefender` | `status`, and exactly one of `detection` and `yara`. Every block also meets the [Bitdefender constraints](bitdefender-1.0.md#constraints) |
| `graylog` | `status` and `query`. Every block also meets the [Graylog constraints](graylog-1.0.md#constraints) |
| `exabeam` | `status`, and `sequences` (each with `query`); `correlation` with two or more sequences. Every block also meets the [Exabeam constraints](exabeam-1.0.md#constraints), and every query the [Exabeam Query Language](../languages/exabeam-1.0.md) (profile `rule`) |
| `google_secops` | `status`, `events`, and `condition`, and `match` with two or more event variables. The sections pass the [YARA-L language](../languages/yara-l-1.0.md) checks, and the block meets the [Google SecOps constraints](google-secops-1.0.md#constraints) |
| `datadog` | `status`, `queries` (each with `query`), and `cases`. Every block also meets the [Datadog constraints](datadog-1.0.md#constraints), and every query the [Datadog search syntax](../languages/datadog-1.0.md) (profile `rule`) |
| `elastic` | `type`, `status`, and `query` (except for `machine_learning`), plus the type object: `threshold`, `new_terms`, `threat`, or `machine_learning` for those types. Every block also meets the [Elastic constraints](elastic-1.0.md#constraints) |

### Shared platform block

Every block includes these fields. Platform specs do not repeat them except where deploy treats one differently.

| Field | YAML key | Type | Required | Default | Description |
|-------|----------|------|----------|---------|-------------|
| `enabled` | `enabled` | boolean | optional | `false` | When `true`, the block is active for deploy. A rule with no enabled block is still valid. |
| `name` | `name` | string | optional | `""` | Platform-specific rule name. Empty means the deployer uses the rule `name`, where that platform has a name field. |
| `platform_schema` | `schema` | string | optional | null | Schema identifier. Canonical value: the identifier of the block's spec. Templates emit it. Validation does not require it, and a block without it is the platform's default revision. |
| `status` | `status` | string | required | none | Deployment status for this block, on every platform. It MUST be a status name from [deployment.md](../deployment.md): the deploy planner selects on it. A block without it is invalid. `DISABLEMENT` disables an existing rule; `DELETION` removes it. Other strategies deploy it enabled. |
| `flags` | `flags` | list[string] | optional | null | Free-form flags. A [modifier](../modifiers.md)'s `conditions.flags` matches on them, on every platform. |
| `tenants` | `tenants` | list[string] | optional | null | Tenant names this block targets. Empty or omitted means every tenant the run reaches. |
| `exclusions` | `exclusions` | list[[entry](../exclusions.md#the-entry)] | optional | null | Matches that are expected, on every tenant or on some, until a date ([exclusions](../exclusions.md)). A platform or a kind of rule that takes none reports `exclusion_unsupported`. |
| `contributors` | `contributors` | list[string] | optional | null | People credited on the platform rule. CrowdStrike joins them into the rule comment. |

These fields are those of a `rule::1.x` document. On `rule::2.0` the envelope is defined in [rule-2.0](../objects/rule-2.0.md#platform-block): it adds the required `alert_severity`, has no `contributors`, and refuses a legacy `schema`.

`schema` is the YAML key. The model field is `platform_schema` because `schema` would collide with the base model's schema method.

### Where a rule revision puts each field

A platform's payload is the same in every rule revision, and so is its schema identifier. What differs is where the rule holds the block and the fields the block falls back to. The platform specs, and the other specs that read a rule ([deployment](../deployment.md), [modifiers](../modifiers.md), [drift](../drift.md), [backtest](../backtest.md), [sharing](../sharing.md), [validation](../validation.md)), name the `rule::1.x` paths. For a `rule::2.0` document an implementation MUST read them as this table says:

| Written in a spec | On `rule::2.0` |
|---|---|
| `configurations.<platform>` | `rule.detection.<platform>`, also in the path of every finding, edit and write-back |
| `response.alert_severity` | `rule.detection.<platform>.alert_severity`. It is always set, so the default of a platform for a missing one is never used. |
| the rule's `description` | `rule.description` |
| the rule's `techniques`, alone or united with the inherited ones | the rule's [resolved techniques](../objects/rule-2.0.md#attck-techniques): its own list, or the inherited ones when it has none. Never the union. |
| `detection_model` | each entry of `rule.requirements` |
| `response.responders`, `response.playbook` | `rule.analysis.responders`, `rule.analysis.playbook` |
| `response.procedure`, `response.procedure.analysis` | the [rendered analysis](../objects/rule-2.0.md#rendering-the-analysis) |
| `response.procedure.searches[]`, its `system` | `rule.analysis.steps[].searches[]`, its `platform` |
| the block's `contributors` | `metadata.contributors`, then `metadata.author` when there is none |
| the rule's root `severity` | the [derived severity](../objects/rule-2.0.md#severity) |
| the rule's root `status` | nothing: only the blocks have one |

- The payload is what is left of a block when the envelope fields are taken off. A platform's model, its constraints and its [modifiers](../modifiers.md) see the same payload in every revision.
- What is written on a tenant for two documents that say the same thing in two revisions MUST be the same request, marker included. A document's revision MUST NOT appear in it.
- A field of the platform spec, such as `severity` on Bitdefender, keeps its name, its scale and its precedence over `alert_severity`.
- **Splunk.** An implementation MAY use the first search of `rule.analysis` with `platform: splunk` as the drilldown of a notable when the block sets no `drilldown.*`, with each placeholder replaced as [rule-2.0](../objects/rule-2.0.md#parameters) requires. The form Splunk's `$field$` tokens need for that is not verified on a tenant, so no implementation is required to.
- **Splunk macros, Falco macros and lists.** They are configuration of the tenant, not part of a rule, and do not depend on the rule's revision ([splunk-macros-1.0](splunk-macros-1.0.md), [sysdig-falco-1.0](sysdig-falco-1.0.md)).

### Platform configuration location

Workspace TOML enables a platform and holds tenant credentials. It is not the rule block.

| Location | Purpose |
|----------|---------|
| `opentide/data/configurations/platforms/<id>.toml` | Bundled defaults |
| `.opentide/configurations/platforms/<id>.toml` | Client override |

```toml
[platform]
enabled = false
name = "Microsoft Sentinel"
description = "Microsoft Sentinel analytics rules"
```

A platform file is identified by its file name: `platforms/sentinel.toml` is the `sentinel` platform. It holds no identifier key. Its top-level keys are `platform`, `modifiers` (an array of tables), and `tenants` (an array of tables), plus the arrays a platform spec adds (`sysdig.toml`'s `[[macros]]` and `[[lists]]`, `splunk.toml`'s `[[macros]]` and its `[actions.<name>]` tables ([splunk-2.0](splunk-2.0.md#workspace-actions))).

#### The `[platform]` table

`[platform]` takes these keys and no others:

| Key | Type | Required | Default | Description |
|-----|------|----------|---------|-------------|
| `enabled` | boolean | optional | `false` | Load the platform and deploy to it. |
| `name` | string | optional | null | Display name of the platform. |
| `description` | string | optional | `""` | What the platform is. |

Any other key under `[platform]` is an unknown key and fails configuration load with `unknown_key`, on every platform. That includes `identifier`, `subschema`, and `flags`, which earlier examples carried: the platform's identity is its file name, and `flags` belong to a rule's platform block (the [shared block](#shared-platform-block)), not to the file. A `[tide]` table is unknown too. The repository's fixture checker (`scripts/platform_config_keys.py`) asserts that every `[platform]` table in a TOML example in this repository, in a spec or a fixture, uses only these keys.

All bundled platforms default to `enabled = false`. Enable one by setting `enabled = true` under `[platform]`. Tenant tables, [modifiers](../modifiers.md), and secrets live in the same file and are configuration, not part of `platform::<identifier>::1.0`. A modifier cannot edit the shared fields `status`, `enabled`, `flags`, `tenants`, or `schema`.

### External rule ids

Platform blocks MUST NOT contain vendor-assigned external identifiers. SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, and Datadog use the committed deployment-state shard defined in [deployment-state.md](../deployment-state.md), and so does a HarfangLab YARA file. Microsoft Defender, Sentinel, a HarfangLab Sigma rule, and Elastic use `metadata.uuid`; Carbon Black Cloud uses `metadata.uuid` for the IOC and the title for the report; Splunk uses its saved-search identity.

| Platform | How deploy addresses the remote rule | Where a vendor id lives |
|----------|--------------------------------------|-------------------------|
| `sentinel` | `metadata.uuid` is the analytics rule id | Nowhere |
| `microsoft_defender` | `opentide-` and `metadata.uuid` is the Graph detection-rule id ([rule id](microsoft-defender-1.0.md#rule-id)) | Nowhere |
| `splunk` | 1.0: the saved-search name. 2.0: the saved search whose `action.opentide.param.rule_id` is `metadata.uuid` ([splunk-2.0](splunk-2.0.md#finding-the-saved-search)) | Nowhere |
| `sentinel_one` | SentinelOne-assigned STAR rule id | `.opentide/states/deployment/<uuid>.json` |
| `carbon_black_cloud` | `metadata.uuid` on the IOC; title on the report | Nowhere |
| `crowdstrike` | CrowdStrike-assigned correlation rule id | `.opentide/states/deployment/<uuid>.json` |
| `harfanglab` | Sigma: `metadata.uuid`. YARA file: the HarfangLab-assigned id, from the create answer or the marker lookup ([harfanglab-1.0](harfanglab-1.0.md#yara-files)) | Nowhere for a Sigma rule; `.opentide/states/deployment/<uuid>.json` for a YARA file |
| `elastic` | `metadata.uuid` is the Kibana `rule_id`, in every tenant and space | Nowhere |
| `sysdig` | Sysdig-assigned Falco rule id, with the policy ids deploy added it to | `.opentide/states/deployment/<uuid>.json` |
| `bitdefender` | GravityZone-assigned custom rule id (24 hex) | `.opentide/states/deployment/<uuid>.json` |
| `graylog` | Graylog-assigned event definition id (24 hex) | `.opentide/states/deployment/<uuid>.json` |
| `exabeam` | Exabeam-assigned correlation rule id (UUID) | `.opentide/states/deployment/<uuid>.json` |
| `google_secops` | Google-assigned rule id (`ru_<uuid>`) | `.opentide/states/deployment/<uuid>.json` |
| `datadog` | Datadog-assigned detection rule id (verbatim text) | `.opentide/states/deployment/<uuid>.json` |

Elastic Security ([elastic-1.0](elastic-1.0.md), [RFC 0007](../../rfcs/0007-elastic-security-platform.md)) addresses every rule by `metadata.uuid`. Elastic never stores an external id: Kibana's internal `id` is not recorded in a block or in deployment state.

`rule_id`, `rule_id_bundle`, and `rule_id::<tenant>` are legacy keys from before [RFC 0010](../../rfcs/0010-deployment-external-ids.md). Static validation and every deploy path MUST reject them with `external_id_in_rule`, on every platform block, whether or not a shard also holds the id. No loader folds them into a field. `opentide deploy migrate-state` moves the values of every platform that keeps ids into shards (SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, and Datadog) and removes the keys from every other platform with an `external_id_unused` warning ([deployment-state](../deployment-state.md#migration)).

### Generated schema drift

Published JSON Schema is built from the models plus a `required` overlay. The overlay currently names fields the model does not require:

| Platform | Overlay `required` beyond the model |
|----------|--------------------------------------|
| `sentinel` | `grouping`, `entities` |
| `splunk` | `scheduling` |

`opentide validate` follows the model, not the overlay. A Sentinel block without `grouping` validates. Deploy of that block fails. Editor validation that consumes the generated schema may reject objects the engine accepts.

The same overlay sets a default for `schema` that is the legacy identifier. The model default is null, and the bundled templates write `platform::<identifier>::1.0`. Validation accepts both. Splunk, Carbon Black, and Elastic also set a `pattern` that only matches the legacy identifier shape (`^splunk::[1-9]\.[0-9]$`, `^carbon_black_cloud::[1-9]\.[0-9]$`, `^elastic::[1-9]\.[0-9]$`). That pattern rejects `platform::splunk::1.0`, `platform::carbon_black_cloud::1.0`, and `platform::elastic::1.0`. `opentide validate` does not apply it. Elastic has no legacy identifier, so its generated default `elastic::1.0` names no schema that ever existed.

Splunk extras also name `threshold`, `throttling`, and `security_domain` on the block root, and `cron` and `lookback` directly under `scheduling`. Those properties are not on the model. The generator skips an extra whose property is missing. The live keys are the nested ones in [splunk-1.0.md](splunk-1.0.md).

| Platform | Generated default `schema` |
|----------|----------------------------|
| `sentinel` | `sentinel::2.4` |
| `microsoft_defender` | `platform::microsoft_defender::1.0` |
| `splunk` | `splunk::3.0` |
| `sentinel_one` | `sentinel_one::2.0` |
| `crowdstrike` | `crowdstrike::2.0` |
| `harfanglab` | `harfanglab::2.0` |
| `carbon_black_cloud` | `carbon_black_cloud::3.0` |
| `elastic` | `elastic::1.0` |
| `sysdig` | `platform::sysdig::1.1` |
| `bitdefender` | `platform::bitdefender::1.0` |
| `graylog` | `platform::graylog::1.0` |
| `exabeam` | `platform::exabeam::1.0` |
| `google_secops` | `platform::google_secops::1.0` |
| `datadog` | `platform::datadog::1.0` |

### Entry points

Deployers register via `opentide.platforms` entry points. Validators load from `opentide.validation.<platform>_query` when the platform supports query validation.

## Relationships

- [rule-1.0.md](../objects/rule-1.0.md) — `configurations` blocks
- [rule-2.0.md](../objects/rule-2.0.md): `rule.detection` blocks, and the envelope of that revision
- [configuration.md](../configuration.md) — platform TOML merge
- [deployment.md](../deployment.md) — `status` strategies
- [validation.md](../validation.md) — `validate` and `validate query`
- [drift.md](../drift.md) — the `drift` capability, read-backs and parity fixtures
- [backtest.md](../backtest.md) — the `backtest` capability, each platform's target fidelity and alert model
- [deployment-state.md](../deployment-state.md) — where SentinelOne, CrowdStrike, Sysdig, Bitdefender, Graylog, Exabeam, Google SecOps, and Datadog ids live
- [metaschema-keywords.md](../metaschema-keywords.md) — `tide.config.systems::enabled`, `recomposition`
- Platform specs linked in the [Summary](#summary)

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Platform enabled | `false` in bundled TOML | `.opentide/configurations/platforms/<id>.toml` |
| Block `enabled` | `false` | Per-block YAML |
| Block `status` | none: required on every platform, with no default. The rule-level `status` does not stand in for it. | Per-block YAML |
| Block `schema` | omitted | Templates write `platform::<identifier>::1.0` |

Vocabulary files are not platform configuration. See [configuration.md](../configuration.md).

## Examples

- Sentinel block on a full rule: [fixtures/valid/rule-1.0.yaml](../../fixtures/valid/rule-1.0.yaml)
- Blocks of four platforms on `rule::2.0`: [fixtures/valid/rule-2.0-payload-severity.yaml](../../fixtures/valid/rule-2.0-payload-severity.yaml)
- One minimal block per platform: [fixtures/platforms/](../../fixtures/platforms/)

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.16 | 2026-12-13 | A `drift` column in the capability matrix, `yes` or `no` per platform, beside deploy and query validation ([drift](../drift.md), [RFC 0024](../../rfcs/0024-drift-detection.md)). Every row is `no`: no read-back has merged yet. |
| 1.17 | 2026-12-13 | The Drift note follows [drift](../drift.md) 1.3: a platform is compared with its unchanged check whether or not its deploy reads first, and the deploy defects known at drift 1.0 are fixed but CrowdStrike's `start`/`end`. |
| 1.18 | 2026-12-13 | The Drift note follows [drift](../drift.md) 1.4: nine read-backs are implemented but not qualified, since no tenant answer has been recorded; every `drift` capability stays `no`. |
| 1.19 | 2026-12-13 | The Drift note: Sysdig's read-backs (`rule` and its three other kinds) are stated in [sysdig-1.1](sysdig-1.1.md#drift-read-back), implemented but not qualified; every `drift` capability stays `no`. |
| 1.20 | 2026-12-13 | The Drift note: the read-backs of SentinelOne ([specifications #177](https://github.com/opentidehq/specifications/pull/177)), Sentinel, Datadog and Bitdefender are now stated in their platform specs, and the note lists every platform's; implemented but not qualified; every `drift` capability stays `no`. |
| 1.21 | 2026-12-13 | A `backtest` column in the capability matrix, `no` for every platform until its backtester lands, and each platform's target fidelity in the note ([backtest](../backtest.md), [RFC 0023](../../rfcs/0023-backtesting-and-alert-budgets.md)). |
| 1.22 | 2026-12-15 | The `backtest` column names each platform's fidelity, now that every backtester, its recorded answers and its semantics fixtures have landed: `native`, `replayed` or `estimated`, and `unsupported` for HarfangLab, Sysdig and Bitdefender ([backtest](../backtest.md), opentide [#3667](https://github.com/opentidehq/opentide/issues/3667)). |
| 1.23 | 2026-12-18 | Block `status` is required on every platform, in the shared block, the static-validation bar and the defaults; the generated-schema drift row `every platform \| status` is dropped, as the model requires it ([specifications#50](https://github.com/opentidehq/specifications/issues/50)). The `[platform]` table of a platform file takes `enabled`, `name` and `description` only: the examples no longer show `identifier`, `subschema` or `flags`, which opentide refuses as unknown keys, and a fixture checker holds it ([specifications#78](https://github.com/opentidehq/specifications/issues/78)). Corrections, no new contract; platform `schema_id`s stay `::1.0`. |
| 1.15 | 2026-12-10 | Sysdig moves to `platform::sysdig::1.1` ([sysdig-1.1](sysdig-1.1.md), [RFC 0028](../../rfcs/0028-sysdig-live-tenant-corrections.md)): policies by id, a source registry, membership reconciled against deployment state. A block that declares `platform::sysdig::1.0` is read under 1.1's rules; [sysdig-1.0](sysdig-1.0.md) is deprecated. |
| 1.13 | 2026-12-04 | Datadog Cloud SIEM joins the matrix as the fourteenth platform ([datadog-1.0](datadog-1.0.md), [RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md)), as opentide 1.2.0 shipped it: `log_detection` rules through the v2 Security Monitoring API; live validation of the whole rule (in the `--live` allowlist) and offline checks of the [Datadog search syntax](../languages/datadog-1.0.md); the rule id lives in deployment state. |
| 1.12 | 2026-12-01 | The Microsoft Defender detection-rule id is `opentide-` and `metadata.uuid` ([microsoft-defender-1.0](microsoft-defender-1.0.md#rule-id) 1.2), as Graph refuses an id that begins with a digit ([opentide#1886](https://github.com/opentidehq/opentide/issues/1886)). Still no stored id. |
| 1.11 | 2026-11-25 | Microsoft Defender (`microsoft_defender`, [microsoft-defender-1.0](microsoft-defender-1.0.md), [RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md)) replaces Microsoft Defender for Endpoint (`defender_for_endpoint`), which is removed. It is a KQL custom detection on the Microsoft Graph beta API, in the `--live` allowlist, addressed by `metadata.uuid` with no stored id. A `defender_for_endpoint` block is an unknown key. |
| 1.10 | 2026-11-12 | Google Security Operations joins the matrix as the thirteenth platform ([google-secops-1.0](google-secops-1.0.md), [RFC 0019](../../rfcs/0019-google-secops-yara-l.md)): YARA-L 2.0 rules through the Chronicle API v1; live query validation with `verifyRuleText` (in the `--live` allowlist) and offline YARA-L checks ([yara-l-1.0](../languages/yara-l-1.0.md)); the rule id lives in deployment state. |
| 1.9 | 2026-11-12 | Exabeam New-Scale SIEM joins the matrix as the twelfth platform ([exabeam-1.0](exabeam-1.0.md), [RFC 0018](../../rfcs/0018-exabeam-platform.md)): correlation rules through the Correlation Rules API; in the `--live` allowlist for each sequence filter, through Exabeam Search; the [Exabeam Query Language](../languages/exabeam-1.0.md) is checked offline; the rule UUID lives in deployment state. |
| 1.8 | 2026-11-11 | Graylog joins the matrix as the eleventh platform ([graylog-1.0](graylog-1.0.md), [RFC 0017](../../rfcs/0017-graylog-platform.md)): native event definitions (Filter & Aggregation) on Graylog 6.3 to 7.2; in the `--live` allowlist through `POST /api/search/validate`; the event definition id lives in deployment state. |
| 1.7 | 2026-11-10 | Query validation platforms: the allowlist is the `--live` (tenant) allowlist; `validate query` without `--live` checks offline, YARA and Falco included ([validation 1.9](../validation.md#query-validation)). |
| 1.6 | 2026-11-10 | Bitdefender GravityZone joins the matrix as the tenth platform ([bitdefender-1.0](bitdefender-1.0.md), [RFC 0016](../../rfcs/0016-bitdefender-gravityzone-platform.md)): custom detection and YARA detection rules through the GravityZone Public API; no query validation, offline checks in `opentide validate`; the GravityZone rule id lives in deployment state. |
| 1.5 | 2026-11-10 | YARA is a language spec ([yara-1.0](../languages/yara-1.0.md), [RFC 0015](../../rfcs/0015-yara-language.md)); HarfangLab YARA is checked offline by `opentide validate` (still `supported: false` for `validate query`). A HarfangLab block carries at most one of `sigma` and `yara`. |
| 1.4 | 2026-11-02 | Sysdig Secure joins the matrix as the ninth platform ([sysdig-1.0](sysdig-1.0.md), [RFC 0014](../../rfcs/0014-sysdig-falco-platform.md)): Falco rules deployed through the Sysdig Secure API; no live query validation, an offline Falco check in `opentide validate`; the Sysdig rule id lives in deployment state. |
| 1.3 | 2026-10-20 | Block `tenants`: omitted means every tenant the run reaches; opentide 0.17.0 removed deployment plans. |
| 1.0 | 2026-06-25 | Initial matrix for seven bundled platforms |
| 1.0 | 2026-09-30 | Field contracts moved to per-platform specs. Static validation, registry load, and deploy are specified separately. Generated JSON Schema is no longer described as the field contract. |
| 1.1 | 2026-10-16 | Platform blocks carry no external ids. `rule_id`, `rule_id_bundle`, and the `rule_id::<tenant>` loader alias are removed from every block and fail `external_id_in_rule`; Defender, SentinelOne, and CrowdStrike ids live in [deployment state](../deployment-state.md) ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Elastic is recorded as addressed by `metadata.uuid` with no stored id. Platform `schema_id`s stay `::1.0`. |
| 1.2 | 2026-10-19 | Elastic Security joins the matrix as the eighth platform ([elastic-1.0](elastic-1.0.md), [RFC 0007](../../rfcs/0007-elastic-security-platform.md)): capability row (deploy; live query validation through Kibana rule preview for KQL, Lucene, EQL, and ES\|QL), query-validation allowlist, static-validation bar, `metadata.uuid` identity with no stored id, and its generated-schema `pattern`. `validate query` is a tenant check on every platform in the query-validation allowlist (`--live`). |
| 1.14 | 2026-12-10 | Modifiers are specified in [modifiers](../modifiers.md) for every platform ([RFC 0026](../../rfcs/0026-typed-tenant-modifiers.md)): `flags` match on any platform, and the routing fields cannot be edited. |
| 1.24 | 2026-12-18 | `migrate-state` moves the legacy ids of every platform that keeps ids, not only SentinelOne and CrowdStrike ([deployment-state](../deployment-state.md#migration) 1.20, [opentide#4047](https://github.com/opentidehq/opentide/pull/4047)). |
| 1.25 | 2026-12-19 | SentinelOne's detection language is [S1QL 2.0](../languages/s1ql-1.0.md), checked offline by the analysis engine; the `--live` PowerQuery run is an approximation of STAR rule creation ([sentinel-one-1.0](sentinel-one-1.0.md#query-validation), [RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md)). |
| 1.26 | 2026-12-19 | HarfangLab Sigma is checked offline against the [Sigma language](../languages/sigma-1.0.md) under its `harfanglab` dialect ([harfanglab-1.0](harfanglab-1.0.md#sigma-language-and-dialect) 1.10, [RFC 0036](../../rfcs/0036-sigma-language.md)): the footnote, the `--live` note, and the static-validation bar no longer say Sigma is not checked. `can_validate` stays `false`. |
| 1.27 | 2026-12-22 | HarfangLab: a Sigma rule's `name` is at most 100 characters (`harfanglab_sigma_name`, [harfanglab-1.0](harfanglab-1.0.md) 1.14, [RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md)). |
| 1.28 | 2026-12-22 | HarfangLab: a YARA file's id is the one the tenant assigns, kept in deployment state; a Sigma rule stays addressed by `metadata.uuid` ([harfanglab-1.0](harfanglab-1.0.md) 1.18, [RFC 0042](../../rfcs/0042-harfanglab-sources-and-yara-ids.md)). |
| 1.29 | 2026-12-23 | CrowdStrike's detection language is CQL, checked offline; `--live` stays `supported: false` ([crowdstrike-1.0](crowdstrike-1.0.md#query-validation) 1.6, [specifications#69](https://github.com/opentidehq/specifications/issues/69)). Carbon Black Cloud's Lucene is its process search ([carbon-black-cloud-1.0](carbon-black-cloud-1.0.md#query-language) 1.9, [specifications#70](https://github.com/opentidehq/specifications/issues/70)). |
| 1.30 | 2026-12-23 | The SentinelOne note: a `system: sentinel_one` hunt is checked offline, under the `search` profile of [s1ql-1.0](../languages/s1ql-1.0.md) 1.4 ([opentidehq/opentide#4106](https://github.com/opentidehq/opentide/issues/4106)). No capability of the matrix changes. |
| 1.31 | 2026-12-23 | [Where a rule revision puts each field](#where-a-rule-revision-puts-each-field): the `rule::1.x` paths the specs name, and what each is on [`rule::2.0`](../objects/rule-2.0.md). Payloads and every `schema_id` are unchanged ([RFC 0012](../../rfcs/0012-rule-document-shape.md), [specifications#24](https://github.com/opentidehq/specifications/issues/24)). |
| 1.32 | 2026-12-23 | Splunk has two live revisions: [splunk-2.0](splunk-2.0.md) beside 1.0, which a block with no `schema` still uses ([RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md)). `[actions.<name>]` joins the top-level keys of `splunk.toml`. Errata for Splunk: a legacy identifier, the legacy `search`, and unknown keys inside `scheduling` are refused. |
| 1.33 | 2026-12-23 | `exclusions` joins the [shared platform block](#shared-platform-block), and the matrix gains the **Exclusions** column ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.34 | 2026-12-24 | HarfangLab validates its Sigma rules on the tenant ([harfanglab-1.0](harfanglab-1.0.md#tenant-check-of-a-sigma-rule) 1.45, [opentidehq/opentide#4608](https://github.com/opentidehq/opentide/issues/4608)): `can_validate` is `true`, and `harfanglab` joins the `--live` allowlist. A YARA file is still checked offline only. |
