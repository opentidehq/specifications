---
spec: platform-bitdefender
version: "1.10"
schema_id: platform::bitdefender::1.0
status: normative
supersedes: null
---

# Bitdefender GravityZone (`platform::bitdefender::1.0`)

## Summary

`configurations.bitdefender` is one GravityZone **custom detection rule**. Deploy creates, updates, and deletes it through the GravityZone Public API: JSON-RPC 2.0, Incidents API, `createCustomRule`, `updateCustomRule`, and `deleteCustomRule`.

The block root holds what every GravityZone rule shares: severity, tags, targets, and automatic actions. Below it sits exactly one kind:

- `detection`: a Basic rule, a list of criteria on a process, file, connection, registry, or XDR event;
- `yara`: a YARA detection rule, a [`YaraSignature`](../languages/yara-1.0.md#yarasignature) checked against the [YARA language](../languages/yara-1.0.md) under the Bitdefender profile.

Deploy derives the GravityZone name, description, severity, and tags from the opentide rule. GravityZone exclusion rules are not opentide rules: deploy never creates, updates, or deletes one.

GravityZone assigns every rule a 24-hex id at create time. That id is kept in deployment state ([deployment-state.md](../deployment-state.md)), never on the rule. Every update sends the whole payload.

Shared fields are defined in [platforms](index.md#shared-platform-block). The design and its alternatives are in [RFC 0016](../../rfcs/0016-bitdefender-gravityzone-platform.md).

## Requirements

Static validation (`opentide validate`) and registry load:

- `status` MUST be present, as on `elastic` and `sysdig`.
- A block MUST set exactly one of `detection` and `yara` (`bitdefender_rule_kind`). Any other key at the block root, `exclusion` included, MUST fail as an unknown key.
- A block MUST satisfy every [constraint](#constraints), reported with its code.
- `yara.signature` MUST be checked against the [YARA language](../languages/yara-1.0.md) under the [Bitdefender profile](#yara-profile). Its errors fail static validation; its warnings do not.
- Unknown keys MUST fail, at the block root and inside every object in the field tables.
- Legacy external-id keys (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) MUST fail with `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).

Deploy:

- Bitdefender is state-backed. Deploy MUST follow the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state and store the GravityZone rule id under `platforms.bitdefender.<tenant>`, lower-case, matching `^[0-9a-f]{24}$`.
- Deploy MUST find a rule it holds no binding for only by its [marker](#pull-request-staging), the `opentide:<metadata.uuid>` tag, in the tenant's `getCustomRulesList` listing, and only when there is no binding. It MUST NOT find a rule by name, by description, or by any similarity of titles. A rule with a binding is addressed by its id and is never looked up.
- Deploy MUST NOT call `createCustomRule` unless the returned id can be kept (`deployment_state_ignored`, `deployment_state_unpersisted`). It MUST send `returnRuleId: true`, and MUST fail the rule with `bitdefender_create_no_id` when the answer is not a 24-hex id.
- Every `updateCustomRule` MUST send the whole payload: `ruleId`, `type`, `name`, `description`, `tags`, the full `settings` with every action type the kind allows, and `targets`. GravityZone keeps the stored value of any optional parameter it is not sent.
- Deploy MUST NOT create, update, or delete an exclusion rule (`type: 2`). Every call carries `type: 1`.
- The client MUST send at most 5 `createCustomRule` and `deleteCustomRule` calls per rolling minute per API key, and MUST honour `-32003` and HTTP 429 (`Retry-After`) by waiting and resending the same request.
- A response with an `error` member is a failure, whatever its HTTP status.
- Deploy MUST NOT write to the rule file.

Query validation:

- `opentide validate query --platform bitdefender --live` MUST report `supported: false`. GravityZone has no dry run in its API. Without `--live`, `validate query` checks YARA offline, as `opentide validate` does.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `severity` | string | optional | [derived](#severity) | `Low`, `Medium`, or `High` |
| `tags` | list[string] | optional | null | Extra GravityZone tags. Deploy adds the [derived tags](#tags). |
| `targets` | [BitdefenderTargets](#targets-bitdefendertargets) | optional | tenant `targets` | Endpoint tags, or companies on a partner tenant, the rule applies to. Neither means the whole company. |
| `actions` | [BitdefenderActions](#actions-bitdefenderactions) | optional | null | Automatic actions |
| `detection` | [BitdefenderDetection](#detection-bitdefenderdetection) | conditional | — | A Basic detection rule (`type: 1`, `subtype: 0`) |
| `yara` | [BitdefenderYara](#yara-bitdefenderyara) | conditional | — | A YARA detection rule (`type: 1`, `subtype: 1`) |

The shared `name` is the GravityZone rule name. Empty means the opentide rule `name`.

### `detection` (BitdefenderDetection)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `target` | string | yes | — | A GravityZone detection target, as the API spells it: `process`, `file`, `connection`, `registry`, `user connection`, `email`, `application`, `key vault`, `role`, `policy`, `sharing link`, `url`, `ssh key`, `launch template`, `service principal`, `user group`, `automation account`, `automation account hook`, `certificate authority`, `api`, `bucket`, `jira project`, or `confluence page` |
| `criteria` | list[Criterion] | yes | — | At least one. All criteria must match (AND). |
| `alert` | string | optional | null | A GravityZone alert (detection) name. Sent as `filters: [{"field": "detection", "value": <alert>}]`. |

`criteria[]` (Criterion) has `field` and **exactly one** relation key:

| Field | Type | Description |
|-------|------|-------------|
| `field` | string | API field name (`Process.CommandLine`) from the [criteria catalogue](#criteria-catalogue) for the `target` |
| `is` | string or integer | Exact match. Sent as `relation: "is"`. |
| `contains` | string | Substring, with `*` and `?` wildcards. Sent as `relation: "contains"`. |
| `any` | list[string or integer], non-empty | Any of the values. Sent as `relation: "any"`. |

### `yara` (BitdefenderYara)

A [`YaraSignature`](../languages/yara-1.0.md#yarasignature), plus:

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `signature` | string | yes | — | The YARA signature: imports, then one or more YARA rules, written out in the block. Sent as `settings.yaraQuery`, verbatim. |
| `on_access` | boolean | optional | `true` | On-access scanning with this rule (`settings.status`). With `false`, the rule serves on-demand scans only. |

### `targets` (BitdefenderTargets)

| Field | Type | Description |
|-------|------|-------------|
| `endpoint_tags` | list[string] | Aliases from the tenant's `endpoint_tags` table. Each resolves to `{tagId, companyId}`. |
| `companies` | list[string] | Partner tenants: aliases from the tenant's `companies` table. Each resolves to a company id. |

When `targets` is present, exactly one of the two is set, and its list is non-empty and holds no blank alias (one that is empty or only whitespace). A rule file carries aliases, never GravityZone ids, because ids differ per tenant. An alias the tenant does not define fails that rule at deploy (`bitdefender_target_unknown`).

### `actions` (BitdefenderActions)

A map. Each key appears at most once.

| Key | GravityZone `type` | Value | Allowed with |
|-----|--------------------|-------|--------------|
| `isolate` | 1 | `true` | `detection`, `yara` |
| `collect_investigation_package` | 2 | `true` | `detection`, `yara` |
| `sandbox` | 3 | `true` | `detection` with a `process` or `file` target or a `*.CreatedBy.*` criterion; `yara` |
| `kill_process` | 4 | `true`, or `{include_parent: bool, include_children: bool}`, each default `false` | `detection` with a `process` or `file` target or a `*.CreatedBy.*` criterion |
| `antimalware_scan` | 5 | `quick` or `full` | `detection`, `yara` |
| `quarantine` | 6 | `true`, or `{include_parent: bool, include_children: bool}`, each default `false` | as `sandbox` |
| `risk_scan` | 7 | `true` | `detection`, `yara` |

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code:

| Code | Constraint |
|------|------------|
| `bitdefender_rule_kind` | Exactly one of `detection` and `yara` is set. |
| `bitdefender_target` | `target` is a detection target from the [`detection`](#detection-bitdefenderdetection) table. The exclusion-only targets `flow` and `bitbucket repository` are refused. |
| `bitdefender_criterion_shape` | A criterion has `field` and exactly one of `is`, `contains`, and `any`. `is` is a string or an integer, `contains` is a string, and `any` is a non-empty list of strings or integers. A boolean is none of these. |
| `bitdefender_criterion_field` | `field` belongs to the `target` in the [criteria catalogue](#criteria-catalogue). `detection`, the alert filter, is never a criterion field: on every target it is this error, and the block writes `alert` instead. |
| `bitdefender_criterion_relation` | Enum fields take `is` or `any`; `File.CertificateSignedStatus`, `Connection.Protocol`, and `Registry.DataType` take `is` only. `contains` is not allowed on `*.MD5` and `*.SHA2`. |
| `bitdefender_criterion_value` | An enum field's value is one of its values. A port is an integer from 0 to 65535. |
| `bitdefender_criteria_combination` | The catalogue's pairing rules hold. EDR-only and XDR-only fields or values are not mixed. `File.Certificate*` needs `File.Name` or `File.FullPathName`. `Connection.Protocol` needs `Connection.Domain`. An XDR detection uses `alert` or an operation criterion, not both. |
| `bitdefender_action_scope` | Each action is allowed for the kind and target ([`actions`](#actions-bitdefenderactions)). |
| `bitdefender_targets_shape` | `targets`, when present, sets exactly one of `targets.endpoint_tags` and `targets.companies`; the list is non-empty and holds no blank alias. |
| `bitdefender_severity` | `severity` is `Low`, `Medium`, or `High`. |
| `bitdefender_yara_ascii` | `yara.signature` holds ASCII characters only. |
| `bitdefender_yara_size` | `yara.signature` is at most 30,000 characters. |
| `bitdefender_name_duplicate` | Workspace check: no two enabled `bitdefender` blocks resolve to the same GravityZone [name](#name-and-description). GravityZone refuses a second rule with one name in a company. |

Every implementation reports each code at the same `field_path`, so opentide and the editor name the same finding. Paths are under `configurations.bitdefender`:

| Code | `field_path` |
|------|--------------|
| `bitdefender_rule_kind` | the block |
| `bitdefender_target` | `detection.target` |
| `bitdefender_criterion_shape`, `bitdefender_criterion_field`, `bitdefender_criterion_relation`, `bitdefender_criterion_value` | `detection.criteria.<N>`, the criterion; `detection.criteria` when the list itself is empty or not a list |
| `bitdefender_criteria_combination` | `detection.criteria` |
| `bitdefender_action_scope` | `actions.<key>` |
| `bitdefender_targets_shape` | `targets` |
| `bitdefender_severity` | `severity` |
| `bitdefender_yara_ascii`, `bitdefender_yara_size` | `yara.signature` |
| advisories | `detection.criteria.<N>` for `bitdefender_registry_full_hive` and `bitdefender_contains_no_wildcard`; the block for `bitdefender_severity_collapsed` |

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** unsupported. An applicable entry, from the block or the file, is `exclusion_unsupported`.
- **Target:** none.
- **Operators:** none.
- **Why:** a GravityZone exclusion rule (`type: 2`) is a separate rule that acts on every detection rule, which opentide refuses to manage. Whether it can be limited to one custom rule is **(unverified)**; a criterion of `detection` has no documented negated group. Probe: create an exclusion rule with a `detection` filter on a test company.
- **Goldens:** [bitdefender.yaml](../../fixtures/exclusions/compiled/bitdefender.yaml).

### Criteria catalogue

The fields per target, their kinds, their enum values, and the pairing rules are Bitdefender's [Detection and exclusion criteria for Basic rules](https://www.bitdefender.com/business/support/en/77209-1486297-detection-and-exclusion-criteria.html). The language server ships them as data in `catalogs/bitdefender/criteria.toml`, generated from that page. The EDR targets:

| Target | Fields |
|--------|--------|
| `process` | `Process.Name`, `Process.Path`, `Process.FullPathName`, `Process.CommandLine`, `Process.Parent.Name`, `Process.Parent.Path`, `Process.Parent.FullPathName`, `Process.Parent.CommandLine`, `Process.User`, `Process.MD5`, `Process.SHA2` |
| `file` | `File.Name`, `File.Path`, `File.FullPathName`, `File.Operation`, `File.CreatedBy.Name`, `File.CreatedBy.Path`, `File.CreatedBy.FullPathName`, `File.CreatedBy.CommandLine`, `File.CreatedBy.User`, `File.CertificateSigner`, `File.CertificateIssuer`, `File.CertificateSignedStatus`, and the XDR fields `File.MD5`, `File.SHA2`, `File.Url`, `File.SourceIP`, `File.DestinationIP` |
| `connection` | `Connection.SourceIP`, `Connection.DestinationIP`, `Connection.SourcePort`, `Connection.DestinationPort`, `Connection.Process.Name`, `Connection.Process.Path`, `Connection.Process.FullPathName`, `Connection.Process.CommandLine`, `Connection.Process.User`, `Connection.URL`, `Connection.Domain`, `Connection.Protocol`, `Connection.HTTPUser`, `Connection.HTTPDownloadedFile`, `Connection.HTTPUploadedFile`, `Connection.FTPUser`, `Connection.SSHUser`, `Connection.TelnetUser`, `Connection.SMBDomain`, `Connection.SMBSharePath`, `Connection.SMBUser`, `Connection.WMIExecQuery`, `Connection.FileRemotePath`, `Connection.FileRemoteOperation`, and the XDR fields `Connection.SourceUser`, `Connection.DestinationUser`, `Connection.Email.Subject`, `Connection.<Resource>.Name` for the resources `File`, `Application`, `KeyVault`, `Role`, `Policy`, `SharingLink`, `Url`, `SshKey`, `LaunchTemplate`, `ServicePrincipal`, `UserGroup`, `AutomationAccount`, `AutomationAccountHook`, `Api`, `CertificateAuthority`, `Bucket`, `ConfluencePage`, `JiraProject`, and `Connection.<Resource>.Operation` for those resources and `Email` |
| `registry` | `Registry.Key`, `Registry.Value`, `Registry.Data`, `Registry.DataType`, `Registry.Operation`, `Registry.CreatedBy.Name`, `Registry.CreatedBy.Path`, `Registry.CreatedBy.FullPathName`, `Registry.CreatedBy.CommandLine` |

| Enum field | Values |
|------------|--------|
| `File.Operation` | `rename`, `copy`, `create` (EDR only); `shared`, `downloaded`, `uploaded` (XDR only); `read`, `write`, `move` |
| `File.CertificateSignedStatus` | `is_signed`, `is_unsigned` |
| `Connection.Protocol` | `http/https`, `smb` |
| `Connection.FileRemoteOperation` | `create`, `rem_delete`, `read`, `write`, `move` |
| `Registry.Operation` | `key_created`, `key_deleted`, `key_renamed`, `value_created`, `value_deleted`, `value_written` |
| `Registry.DataType` | `string`, `expandablestring`, `dword`, `qword`, `binary`, `none`, `link`, `resource_list`, `full_resource_descriptor`, `resource_requirements_list` |
| `Connection.<Resource>.Operation` (XDR) | the values the catalogue lists for each resource |

For a target this table does not cover, the catalogue file is the reference. An unknown field there is a warning, not an error, until the catalogue covers it. For `process`, `file`, `connection`, and `registry`, the table above and the catalogue list the same detection fields, and an unknown field is an error.

### YARA profile

The [Bitdefender profile](../languages/yara-1.0.md#platform-profiles) of the YARA language: `yara_x_syntax: refused`, ASCII only, at most 30,000 characters, one or more YARA rules per `signature`, and confirmed modules `pe`, `elf`, `math`, `hash`, and `time`. GravityZone allows at most 50 YARA rules per company.

While `yara_x_syntax` is `refused`, [YARA-X-only syntax](../languages/yara-1.0.md#yara-x-only-syntax) in `yara.signature` is the error `yara_x_only_syntax`. GravityZone's agent ships libyara ([RFC 0016](../../rfcs/0016-bitdefender-gravityzone-platform.md)) and its version is not published. The profile moves to `allowed` once a live deploy confirms GravityZone takes that syntax ([RFC 0020](../../rfcs/0020-yara-x-reference-language.md)). Every other YARA error is YARA-X's: the profile does not emulate libyara, so a signature YARA-X compiles that libyara refuses for a limit (an identifier over 128 characters) passes validation and may fail at the tenant.

### Advisories

Advisories are [warnings](../validation.md#platform-advisories): validation reports them under their code and never rejects the rule.

| Code | When | Why |
|------|------|-----|
| `bitdefender_registry_full_hive` | A `Registry.Key` value starts with a full hive name (`HKEY_LOCAL_MACHINE\…`), compared case-insensitively. | GravityZone accepts it, and the rule never triggers. Write `HKLM`, `HKCU`, `HKCR`, `HKCC`, `HKU` for `HKEY_USERS\<SID>…`, or `HKLU` for any other `HKEY_USERS\…` key. |
| `bitdefender_contains_no_wildcard` | A `contains` value has neither `*` nor `?`. | GravityZone matches it as written; the author most likely meant `*value*`. |
| `bitdefender_severity_collapsed` | `response.alert_severity` is `Critical` or `Informational`, and `severity` is not set. | GravityZone has three levels, so the value is sent as `High` or `Low`. |

### Name and description

GravityZone refuses `<`, `>`, `'`, `"`, and leading whitespace in names, descriptions, and tags. Deploy **normalises** text: `<` → `‹`, `>` → `›`, `'` → `’`, `"` → `”`, and leading whitespace removed.

| GravityZone field | Derivation |
|-------------------|------------|
| `name` | The shared `name`, else the opentide rule `name`, normalised, cut at 128 characters |
| `description` | The opentide `description`, whitespace runs collapsed to one space, trimmed, normalised, cut at 1024 characters (the last kept character replaced by `…` when cut) |

### Severity

`settings.severity` is the block `severity` (`Low` → 1, `Medium` → 2, `High` → 3). Without it, it comes from `response.alert_severity`:

| `response.alert_severity` | `settings.severity` |
|---------------------------|---------------------|
| `Critical` | 3 |
| `High` | 3 |
| `Medium` | 2 |
| `Low` | 1 |
| `Informational` | 1 |
| missing | 2 |

### Tags

Deploy sends the union, in this order and without duplicates:

1. The block `tags`.
2. Each ATT&CK technique id of the rule: its `techniques` plus those inherited through `detection_model`, the union [elastic-1.0](elastic-1.0.md#attck) uses.
3. `opentide`, then `opentide:<metadata.uuid>`.
4. The tenant `tags`.

Each tag is normalised. A tag shorter than 2 characters is dropped, and a tag longer than 128 is cut. The `opentide:<uuid>` tag is for analysts and audits, and it is the marker deploy uses to [adopt](#pull-request-staging) a rule it holds no binding for. The tag is always the lower-case canonical uuid, which normalisation leaves unchanged.

### Tenant setup

```toml
[platform]
enabled = true
name = "Bitdefender GravityZone"
description = "Custom detection and YARA detection rules for GravityZone EDR/XDR."

[[tenants]]
name = "gravityzone-eu"
description = "GravityZone cloud instance 1 (EU)"
strategies = ["RELEASE"]
[tenants.setup]
ssl = true
url = "https://cloudgz.gravityzone.bitdefender.com/api"
api_key = "$GRAVITYZONE_API_KEY"
key_type = "personal"
automatic_actions = true
tags = ["managed-by-opentide"]

[tenants.setup.endpoint_tags]
tier0-servers = { tag_id = "5b680f6fb1a43d860a7b23c8", company_id = "61827b8036492c2fc0718722" }
```

| `tenants.setup` field | Type | Required | Default | Meaning |
|-----------------------|------|----------|---------|---------|
| `url` | string | yes | — | The Control Center API Access URL, ending in `/api`: `https://cloudgz.gravityzone.bitdefender.com/api` (instance 1, EU), `https://cloud.gravityzone.bitdefender.com/api` (instance 2), `https://cloudap.gravityzone.bitdefender.com/api` (instance 3), or a partner console's. Calls go to `<url>/v1.0/jsonrpc/incidents`. |
| `api_key` | string | yes | — | MUST be a `$ENV` reference. The key needs the Incidents API. |
| `key_type` | string | no | `personal` | `personal`: HTTP Basic, the key as user name and an empty password. `service`: `X-API-Key: <key>`. |
| `company_id` | string | no | the key's company | Partner tenants: the company that owns created rules (`companyId`), 24 hex |
| `automatic_actions` | bool | no | `true` | `false` for subscriptions without automatic actions. Deploy then omits `automaticActions` and reports `bitdefender_actions_unsupported` (warning) for a block that sets `actions`. |
| `targets` | table | no | none | Default `targets` for blocks that set none, as `{endpoint_tags = [...]}` or `{companies = [...]}`, with the block's shape: exactly one list, non-empty, no blank alias |
| `endpoint_tags` | table | no | `{}` | Alias → `{tag_id, company_id}`, each 24 hex |
| `companies` | table | no | `{}` | Alias → company id, 24 hex |
| `tags` | list[string] | no | `[]` | Tags added to every rule deployed to this tenant |
| `ssl` | bool | yes | — | Shared tenant setup (TLS verification) |

A tenant with an unknown setup key, a literal `api_key`, an id that is not 24 hex, or a `targets` table that breaks the block's shape fails configuration load. A tenant default never resolves to the whole company: only a tenant without `targets` does. On-premises GravityZone has no Incidents API. An on-premises URL fails the tenant with `bitdefender_incidents_api_unavailable` at the first `-32601` (method not found).

### Deploy

Each request is a JSON-RPC 2.0 `POST` to `<url>/v1.0/jsonrpc/incidents` with `Content-Type: application/json`, a fresh string `id`, and the method's `params`.

| Kind | `type` / `subtype` | `settings` |
|------|--------------------|------------|
| `detection` | 1 / 0 | `status`, `severity`, `target`, `criteriaList` (`[{field, relation, value}]`, in block order), `filters` (`[{field: "detection", value: <alert>}]`, or `[]` without `alert`; omitted on create without `alert`), `automaticActions` |
| `yara` | 1 / 1 | `status`, `severity`, `yaraQuery` (`signature` with `\n` line endings and one trailing newline), `automaticActions` |

`settings.status` is `1`, or `0` under `DISABLEMENT`. On a `yara` rule it is `1` only when `on_access` is `true`, and `0` otherwise.

**Automatic actions.** Every action type the kind allows is sent, in type order, each with `enabled: true` or `false`: types 1–7 for `detection`, and 1, 2, 3, 5, 6, 7 for `yara`. An enabled `kill_process` or `quarantine` carries `settings: {includeParent, includeChildren}`. An enabled `antimalware_scan` carries `settings: {type: 1}` for `quick` or `{type: 2}` for `full`. A disabled entry carries only `type` and `enabled`. With tenant `automatic_actions = false`, `automaticActions` is omitted.

**Targets.** `targets.endpoint_tags` is sent as `targets.endpointTags: [{tagId, companyId}]`, and `targets.companies` as `targets.companiesIds`. Without block or tenant `targets`, the rule applies to the whole company: a create omits `targets`, and an update sends `"targets": {}`. A partner tenant's `company_id` is sent as `companyId` on create.

**Nothing is left to the stored rule.** GravityZone keeps the stored value of any optional parameter an update does not send, so an update sends an explicit value for every parameter the block can change: `filters: []` when `alert` was removed, `targets: {}` when targets were removed. A tenant that refuses an empty value fails the rule with its `error`, rather than leaving the rule scoped or filtered as before.

| Block status strategy | Binding in deployment state | GravityZone calls |
|-----------------------|-----------------------------|-------------------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | `createCustomRule` with `type`, `subtype`, `name`, `description`, `tags`, `settings`, `targets`, and `returnRuleId: true`. The returned id is recorded at once. |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | `updateCustomRule` with `ruleId` and the whole payload: `type`, `name`, `description`, `tags`, `settings`, and `targets` |
| `DISABLEMENT` | present | `updateCustomRule` as above, with `settings.status: 0` |
| `DELETION` | present | `deleteCustomRule` with `ruleId` and `type: 1`, then the binding is removed |
| `DISABLEMENT`, `DELETION` | none | `external_id_missing` (warning), no call |

| Situation | Behaviour |
|-----------|-----------|
| `updateCustomRule` answers `-32002` (resource not found) | Treat the binding as absent: look the rule up by its marker ([Pull-request staging](#pull-request-staging)), adopt it or create it again, and replace the binding, with the `bitdefender_rule_recreated` warning on a create. Under `DISABLEMENT`, create nothing, remove the binding, and warn `bitdefender_rule_missing`. |
| `deleteCustomRule` answers `-32002` | Success. The binding is removed. |
| A create is refused because the name exists in the company | Read the [marker listing](#pull-request-staging). One rule carries the marker: adopt it (`bitdefender_rule_adopted`). None does: `bitdefender_name_conflict`, and deploy MUST NOT adopt the rule by its name. |
| A create gets no answer (timeout, connection reset) | Retry it once. A name conflict on that retry reads a fresh marker listing. One rule carries the marker: the first create succeeded, and the rule is adopted (`bitdefender_rule_adopted`). None does: `bitdefender_create_unconfirmed`, and the operator resolves it in the console. |
| The marker listing finds exactly one rule | `bitdefender_rule_adopted` (log record at WARNING, deploy outcome `adopted`) |
| The marker listing finds several rules | `bitdefender_rule_duplicated` (error), naming every id |
| The marker listing fails | `bitdefender_rule_lookup_failed` (error). Nothing is written. |
| A create answers anything but a 24-hex id | `bitdefender_create_no_id`. The failure names the rule `name`. |
| An update is refused for a type mismatch | `bitdefender_kind_changed`. GravityZone cannot turn a YARA rule into a Basic rule; changing the kind means `DELETION`, then a new deploy. |
| `-32001`, HTTP 401, or HTTP 403 | `bitdefender_tenant_unauthorized`: the tenant stops. |
| `-32003` or HTTP 429 | Wait for `Retry-After`, then resend the same request. A rate-limited request was not executed. |
| An alias in `targets` that the tenant does not define | `bitdefender_target_unknown`, before any call for that rule |
| Any other `error` | The rule fails with its code and `error.data.details`. |

### Pull-request staging

Deploy adopts a rule that already exists on the tenant when it holds no binding for it, so a pull or merge request run, which cannot write the deployment shard, never creates a second copy on a rerun ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [deployment state](../deployment-state.md#deploy-decisions)).

**Marker.** The tag `opentide:<metadata.uuid>`, the lower-case canonical uuid, in the `tags` member of the rule. It is the [tag](#tags) deploy already sends on every `createCustomRule` and `updateCustomRule`, in its existing form. The request body does not change, and no golden changes. The marker is not a new tag form (`opentide_uuid:` is not used on this platform), and it is not the name: a GravityZone name is derived and not unique per rule uuid.

**Listing.** `getCustomRulesList` on `POST <url>/v1.0/jsonrpc/incidents`, params `{type: 1, page, perPage: 100}`, the call [drift](#drift-read-back) uses.

- *Filter.* The method has no tag or name filter, so the match is made client-side. A rule matches when its `tags` list holds an element equal to `opentide:<uuid>`, the whole element compared after trimming, exact case, with no case folding ([deployment-state.md](../deployment-state.md#adoption)). A substring match MUST NOT count. A candidate whose id is already bound to another rule uuid in a shard or an inflight record on this platform and tenant, or listed in any record's `displaced` or `duplicates`, is not a candidate.
- *Paging.* Every page up to `pagesCount`, 100 rules per page (the method's maximum); the listing ends on `pagesCount`, never on a short page alone, and fewer pages answered than `pagesCount` is `bitdefender_rule_lookup_failed`. A listing past 500 pages, with more to read, is `bitdefender_rule_lookup_failed`.
- *Cost.* One listing per tenant per run, made on the first rule that needs a lookup on that tenant and cached for the run, so a run costs `pagesCount` requests per tenant, and none when every rule has a binding. The cache is the one drift reads, and a run that both deploys and reads drift reads it once. A listing made after an unconfirmed create or a name conflict on a create is read again and replaces the cache. Listing requests are not counted against the 5 per minute create and delete limit.

**Outcomes.** Per rule and tenant, when there is no binding in the deployment shard or, in a run that cannot persist state, in the inflight id record:

| Rule marked | Result | Code | Level |
|-------------|--------|------|-------|
| none | `createCustomRule`, and the returned id is recorded | | |
| exactly one | Adopt it. `PREVIEW`, `RELEASE`, `UNIVERSAL`: `updateCustomRule` with the whole payload. `DISABLEMENT`: the update with `settings.status: 0`. `DELETION`: `deleteCustomRule`. The id is recorded as a create's is. | `bitdefender_rule_adopted` (tenant, id, rule uuid) | log record at WARNING; sets no warning flag and no exit code |
| several | The rule fails. Nothing is written. The failure names every id. | `bitdefender_rule_duplicated` | error |
| the listing fails (an error member, non-2xx after retries, an answer without `items` and `pagesCount`, more than 500 pages) | The rule fails. Nothing is written, and deploy MUST NOT fall through to a create. | `bitdefender_rule_lookup_failed` | error |
| none, under `DISABLEMENT` or `DELETION` | no call | `external_id_missing` | warning |

A refused key (`-32001`, HTTP 401 or 403) on the listing stops the tenant with `bitdefender_tenant_unauthorized`, as on any call. An adopted rule of another kind than the block fails with `bitdefender_kind_changed`: deploy compares the listed item's `subtype` with the block's before writing, and MUST NOT send `updateCustomRule` when they differ. An item whose `subtype` is absent, or is neither `0` nor `1`, does not fail the listing: the update is sent, and GravityZone's type-mismatch refusal gives the same code. A deletion compares no kind. When a request to an adopted rule fails for any reason but `-32002`, a kind refusal included, the adopted id is still recorded (except under `DELETION`) and `bitdefender_rule_adopted` is still raised, whether the rule was found before a create or on a name conflict. A recorded binding whose update answers `-32002`, in every run and not only a pull-request run, is treated as no binding: the marker is looked up first, then the rule is adopted or created, replacing the stale id (in a run that persists state the shard id is replaced; the `bitdefender_rule_recreated` warning of [Deploy](#deploy) applies to the create).

**Name conflicts.** A create refused for its name, and an unconfirmed create, read the same listing. A name conflict is settled by the marker: one marked rule is adopted, and none is still `bitdefender_name_conflict` or `bitdefender_create_unconfirmed`. A rule that has the name and not the marker is never adopted.

**Inflight id record.** A pull or merge request run records the adopted or created id as `platforms.bitdefender.<tenant>`, 24 lower-case hex digits, matching `^[0-9a-f]{24}$`, in `.opentide/inflight/deployment/<uuid>.json` with the `changes` entry of the request ([deployment state](../deployment-state.md#the-inflight-id-record)). `opentide deploy retire-staging` removes the closed change (closed unmerged, or merged into a non-default base) from every list that names it, and never writes a shard. A binding whose list becomes empty (no open or merged change holds it) is deleted on the tenant after the ownership check and the release guard below, and then removed. The ownership check comes first: no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and deploy reads the rule from the tenant's `getCustomRulesList` listing and deletes it only when its `tags` hold this rule's marker; a rule the read does not find counts as deleted. The delete calls `deleteCustomRule` (`ruleId`, `type: 1`) on the staging tenant; `-32002` counts as done, and the binding is removed once the delete succeeds. The release guard: on a tenant that accepts `RELEASE`, retire never deletes a rule that the fetched default-branch tip holds and that targets this platform and tenant (read from the tip, never the pull request's merge ref), because production owns it. A rule beside another id the shard binds is not protected ([deployment state](../deployment-state.md#the-release-tenant-guard), [opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)). A binding that fails the ownership check or the release guard is removed from this record, the rule is left on the tenant, and `staging_retired` is logged as left; this is not `staging_retire_failed`, which is only for a delete the vendor refused or an answer that cannot be read. Unmerged content left on a tenant that accepts both strategies is overwritten at that rule's next production deploy, as on any such tenant today. A binding that still lists a merged change is kept. The scheduled run is a sweep over every record: it also retires a PREVIEW-only tenant's binding that no open or merged change holds or whose rule the tip no longer targets at that platform or tenant, and it covers a stacked pull request merged into another base, which the GitHub `closed` trigger does not fire for. Retire never writes a shard. `staging_cleanup` deletes the record's `displaced` and `duplicates` entries on the tenant with the same `deleteCustomRule` call and the same ownership check; for a `displaced` entry the shard proved ownership, so the marker requirement is skipped. The release guard applies to the rule a `changes` list holds, not to `displaced` or `duplicates` entries, which production no longer deploys.

**Not verified.** No GravityZone tenant was available. Unverified: that `getCustomRulesList` returns `tags` as sent, with `opentide:<uuid>` unchanged and not reordered or dropped; the envelope (`result.items`, `result.pagesCount`); that 100 is accepted for `perPage`; that the listing covers every rule of the company, partner child companies included; and the refusal a duplicate name gets. An answer that does not match reads as `bitdefender_rule_lookup_failed` and never as no rule. The fixtures are synthetic.

### Query validation

| Check | Bitdefender |
|-------|-------------|
| `opentide validate` (offline) | yes: the constraints, the criteria catalogue, and the YARA language for `yara.signature` |
| `opentide validate query` (offline) | YARA: `yara.signature`, and a `.yar` or `.yara` file under the `bitdefender` profile |
| `opentide validate query --live` | no (`supported: false`) |
| `opentide query` | no |

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads, and it is the listing [pull-request staging](#pull-request-staging) shares: both read the same per-tenant listing.

- **Endpoint.** JSON-RPC 2.0 `POST <url>/v1.0/jsonrpc/incidents`, method `getCustomRulesList`, params `{type: 1, page, perPage: 100}`, every page up to `pagesCount`. Without `type: 1` the list is the exclusions. One listing is read per tenant per run, kept on the connector and cleared at the start of each run; a rule is found in it by the id deployment state records.
- **Not found.** The API has no id filter, so there is no per-rule signal. An id absent from a complete listing (every page answered) is `missing`. A listing that fails on any page is `unreadable`, or `not_reached` for a refused key or a `-32002`, never `missing`.
- **Answer.** `result.items[]`, rules with `id`, `name`, `owner`, `description`, `companyId`, `tags`, `type`, `subtype`, `settings`, and `targets`. The verdict is `bitdefender::unchanged` on the `updateCustomRule` a deploy would send: a member the body sends must be held as sent, and a member the block no longer sets (`description`, `tags`, `targets`, `settings` members) must be empty, because an update keeps what it is not sent. `settings.enableAutomaticActions`, which GravityZone writes itself, is ignored.
- **Disablement.** `updateCustomRule` with `settings.status` `0` creates nothing for a rule it does not find, so a rule held disabled or absent is in sync.
- **Deletion.** `deleteCustomRule`: a rule absent is in sync, a rule held is `lingering`.
- **Unverified.** The envelope (`result.items`, `result.pagesCount`, `page`, `perPage`, `total`); `-32002` on a list read; `targets` read back as `companies` rather than `companiesIds`; tags reordered or normalised; the setting names inside `automaticActions`; whether `filters: []` is echoed. Each of these reads `drifted` or `unreadable`, never `in_sync`.

The fixtures of this read-back are synthetic: no recorded GravityZone answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md): shared fields, capability matrix, external ids
- [yara-1.0](../languages/yara-1.0.md): `YaraSignature`, the YARA language, the Bitdefender profile
- [deployment-state.md](../deployment-state.md): the GravityZone rule id
- [deployment.md](../deployment.md): status strategies
- [rule-1.0.md](../objects/rule-1.0.md): `response.alert_severity`, `techniques`, `detection_model`, `description`
- [validation.md](../validation.md): static validation, advisories, query validation
- [RFC 0016](../../rfcs/0016-bitdefender-gravityzone-platform.md): design, research, and alternatives

## Defaults & overrides

| Field | Default |
|-------|---------|
| GravityZone name | Shared `name`, else the opentide rule `name` |
| `severity` | [Severity](#severity), else Medium (2) |
| `targets` | Tenant `targets`, else the whole company |
| `yara.on_access` | `true` |
| `key_type` | `personal` |
| `automatic_actions` | `true` |

## Examples

A Basic detection rule:

```yaml
configurations:
  bitdefender:
    enabled: true
    schema: platform::bitdefender::1.0
    status: STAGING
    tags: [office]
    targets:
      endpoint_tags: [tier0-servers]
    actions:
      kill_process: {include_children: true}
      collect_investigation_package: true
    detection:
      target: process
      criteria:
        - field: Process.Parent.Name
          any: [winword.exe, excel.exe, powerpnt.exe]
        - field: Process.Name
          is: powershell.exe
        - field: Process.CommandLine
          contains: "*-enc*"
```

A YARA detection rule:

```yaml
configurations:
  bitdefender:
    enabled: true
    schema: platform::bitdefender::1.0
    status: PRODUCTION
    actions:
      quarantine: true
      antimalware_scan: full
    yara:
      on_access: true
      signature: |
        import "pe"

        rule Loader_Stage1 {
          strings:
            $cfg = { 43 46 47 21 [4-16] 00 01 }
          condition:
            pe.number_of_sections > 3 and $cfg
        }
```

Fixtures:

- block: [fixtures/platforms/bitdefender.yaml](../../fixtures/platforms/bitdefender.yaml);
- rules: [fixtures/valid/rule-bitdefender-detection-1.0.yaml](../../fixtures/valid/rule-bitdefender-detection-1.0.yaml) and [fixtures/valid/rule-bitdefender-yara-1.0.yaml](../../fixtures/valid/rule-bitdefender-yara-1.0.yaml);
- the tenant they deploy to: [fixtures/platforms/bitdefender/tenant.toml](../../fixtures/platforms/bitdefender/tenant.toml);
- the JSON-RPC bodies deploy sends, without the per-request `id`, under [fixtures/platforms/bitdefender/](../../fixtures/platforms/bitdefender/).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-11-10 | Initial field contract ([RFC 0016](../../rfcs/0016-bitdefender-gravityzone-platform.md)): `detection` and `yara` kinds, criteria catalogue, derived name, description, severity, and tags; whole-payload updates; the GravityZone id in deployment state; no exclusion rules. |
| 1.1 | 2026-11-10 | Clarifications from the first implementation review: an update sends `filters: []` and `targets: {}` when the block has none, so a removed alert filter or target scope does not survive on GravityZone (create still omits them); the `connection` row lists the XDR fields Bitdefender's criteria page gives (`Connection.SourceUser`, `Connection.DestinationUser`, `Connection.Email.Subject`, and a `.Name` and `.Operation` per XDR resource); three enum fields take `is` only; value types per relation; one `field_path` per code; the `HKLU` hint for `HKEY_USERS` keys without a SID. Schema id unchanged. |
| 1.2 | 2026-11-10 | `detection` as a criterion field is `bitdefender_criterion_field` (error) on every target, open ones included: the alert filter is written as `alert`. Found where opentide and the language server disagreed. Schema id unchanged. |
| 1.3 | 2026-11-10 | Query validation: `--live` is `supported: false`; without `--live`, `validate query` checks YARA offline ([validation 1.9](../validation.md#query-validation)). Schema id unchanged. |
| 1.4 | 2026-11-10 | `targets` (block and tenant default): when present, exactly one of `endpoint_tags` and `companies`, a non-empty list with no blank alias (`bitdefender_targets_shape`). A tenant `targets` that breaks it fails configuration load and never resolves to the whole company. Clarifies "at most one", which every implementation already read as exactly one. Schema id unchanged. |
| 1.5 | 2026-11-16 | YARA profile: `yara_x_syntax: refused` replaces dialect `libyara4`, so YARA-X-only syntax is `yara_x_only_syntax`; the YARA language is YARA-X 1.x ([yara-1.0](../languages/yara-1.0.md) 1.6, [RFC 0020](../../rfcs/0020-yara-x-reference-language.md)). Schema id unchanged. |
| 1.6 | 2026-12-13 | Drift read-back: the listing endpoint (`getCustomRulesList` with `type: 1`, every page, one listing per tenant per run), the not-found rule (absent from a complete listing is `missing`; a failed listing is `unreadable` or `not_reached`, never `missing`), the answer's members, `bitdefender::unchanged` as the verdict, and the disablement and deletion expectations ([drift](../drift.md) 1.4). Unverified: the list envelope, `-32002` on a list read, `targets` read as `companies`, tag order, the `automaticActions` setting names, whether `filters: []` is echoed. Fixtures synthetic. Schema id unchanged. |
| 1.7 | 2026-12-21 | Pull-request staging: deploy adopts a rule it holds no binding for by the `opentide:<uuid>` tag it already sends, read from the `getCustomRulesList` listing drift uses (client-side exact match, one listing per tenant per run), with `bitdefender_rule_adopted`, `bitdefender_rule_duplicated`, and `bitdefender_rule_lookup_failed`; a name conflict and an unconfirmed create are settled by the marker; the inflight id record and `retire-staging`, which removes the closed change and deletes when the list empties. Matching is exact case on the whole tag, excluding ids bound to another rule uuid; the listing ends on `pagesCount`; a `-32002` binding is re-looked-up in every run. Replaces the rule that deploy never lists or finds a rule by tag. Second and third review rounds: `retire-staging` never writes a shard and deletes a binding whose list empties (no open or merged change holds it) after an ownership check (no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the rule read back carries this rule's marker; not found counts as deleted) and, on a tenant that accepts `RELEASE`, a release guard (it never deletes a rule the fetched default-branch tip holds that targets this platform and tenant); a binding that fails either check is removed and the rule left, logged `staging_retired` as left, and `staging_retire_failed` is only for a refused delete or an unreadable answer; a binding that still lists a merged change is kept; `staging_cleanup` deletes `displaced` and `duplicates` entries the same way (for `displaced` the marker requirement is skipped, the shard having proved ownership); lookups exclude ids listed in any record's `displaced` or `duplicates`. Request bodies and goldens unchanged ([RFC 0041](../../rfcs/0041-pull-request-staging.md), opentidehq/opentide#4228). Schema id unchanged. |
| 1.8 | 2026-12-23 | [Pull-request staging](#pull-request-staging): an adopted rule of another kind is refused by the listed `subtype` before anything is written; an unreadable `subtype` leaves it to GravityZone's refusal. A failed request to an adopted rule keeps the adopted id and `bitdefender_rule_adopted`, on a name conflict too ([opentide#4323](https://github.com/opentidehq/opentide/issues/4323)). Schema id unchanged. |
| 1.9 | 2026-12-23 | [Exclusions](#exclusions): unsupported ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.10 | 2026-12-24 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4678](https://github.com/opentidehq/opentide/issues/4678)): the release guard does not protect a closed change's rule beside another id the shard binds (production's was deleted on the tenant by hand, and the pull request's run created it again): it is deleted, not left. |
