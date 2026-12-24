---
spec: platform-microsoft-defender
version: "1.12"
schema_id: platform::microsoft_defender::1.0
status: normative
supersedes: null
---

# Microsoft Defender (`platform::microsoft_defender::1.0`)

## Summary

`configurations.microsoft_defender` is a Microsoft Defender XDR custom detection rule. opentide's contract is the Microsoft Graph **beta** custom detection API, `https://graph.microsoft.com/beta/security/rules/detectionRules`. The block models every writable property of that API ([Beta API coverage](#beta-api-coverage)). The detection text is KQL (advanced hunting). Query validation is supported.

The Defender rule id is `opentide-` followed by the rule's lowercase canonical `metadata.uuid` (`opentide-8f3c4a7e-1b2d-4c3e-9f0a-1234567890ab`). Graph takes a client-provided `id` on create, so opentide addresses the rule as Sentinel and Elastic do, and keeps no Defender id in [deployment state](../deployment-state.md). The prefix is there because Graph refuses a rule id that begins with a digit, and a uuid begins with one ten times in sixteen ([opentide#1886](https://github.com/opentidehq/opentide/issues/1886)). The proposal is [RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md).

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- The configuration key MUST be `microsoft_defender`. `schema` MAY be omitted; when set it MUST be `platform::microsoft_defender::1.0` (`microsoft_defender_schema`).
- Static validation MUST require `query` and `schedule.frequency`. `query` MUST be non-blank KQL. Every other key MAY be omitted.
- Unknown keys MUST fail static validation, at any level of the block.
- The block MUST NOT contain `rule_id`, `rule_id_bundle`, or `rule_id::<tenant>`. Each fails `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- Static validation MUST reject a block that breaks a [constraint](#constraints), under its code. Every value a Graph beta enum lists for a modelled property, other than the `unknownFutureValue` sentinel, MUST be accepted.
- Validation SHOULD report the [advisories](#advisories) and the [query checks](#query-checks) under their codes. A warning or a note never rejects the rule.
- Deploy MUST address the Defender rule by its [rule id](#rule-id), `opentide-` and the lowercase canonical `metadata.uuid`: the create body's `id` and the `{id}` of every update, disable, and delete. Deploy MUST NOT address a rule under any other id, and MUST NOT read, write, or create a binding in deployment state.
- Deploy MUST always send `alertTemplate.eventGroupingKind` and `detectionAction.incidentConfiguration`, as Graph's defaults when their key is unset. An update MUST also send an explicit value for every other property a key of the block can remove: the empty value, or for `schedule.lookback` the lookback Defender applies to the frequency; a create MUST omit them ([Request body](#request-body)). Deploy MUST NOT send a deprecated Graph property.
- Deploy MUST derive the alert's MITRE tactics from its techniques through the bundled `att&ck` vocabulary ([ATT&CK](#attck)). There is no key that sets tactics.
- Every writable property of the beta API MUST be modelled by a key of this block or listed in [Beta properties not modelled](#beta-properties-not-modelled), with its reason.
- A tenant's `[tenants.setup]` MUST hold `tenant_id`, `client_id`, and `client_secret`, and MAY hold `ssl`. Any other setup key MUST fail configuration load ([Tenant setup](#tenant-setup)).
- Deploy MUST sign in with the OAuth 2.0 client credentials grant and MUST send every rule call to the beta endpoint. No setting changes the endpoint or the API version.
- Deploy MUST NOT send a `PATCH` or `POST` again after a transient answer (`408`, `429`, `502`, `503`, `504`) ([Errors and retries](#errors-and-retries)). A `401` gets one new token and one resend.
- Before it writes a rule, deploy MUST read it (`GET {base}/{id}`) and compare the stored rule with the body ([Stored rule comparison](#stored-rule-comparison)). It MUST NOT write a rule the tenant already holds as the body has it, and MUST report the paths that differ when it writes ([Deploy](#deploy)).

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | KQL. Multiline. Compiled with the applicable [exclusions](#exclusions) before deploy. |
| `schedule` | [DefenderSchedule](#schedule-defenderschedule) | yes | — | How often the rule runs, and how far back each run reads. |
| `alert` | [DefenderAlert](#alert-defenderalert) | optional | null | The alert template. Every field has a deploy-time default. |
| `entities` | [DefenderEntities](#entities-defenderentities) | optional | null | Result columns mapped to the alert's entities. |
| `actions` | [DefenderActions](#actions-defenderactions) | optional | null | Automated actions run on the entities a detection finds. |
| `scope` | [DefenderScope](#scope-defenderscope) | optional | null | Device groups the rule applies to. Omitted: every device. |
| `incident` | [DefenderIncident](#incident-defenderincident) | optional | null | Incident correlation. **Beta-only.** |
| `exclusions` | list[[entry](../exclusions.md#the-entry)] | optional | null | What is expected and not alerted on ([Exclusions](#exclusions)). |

### Constraints from the Graph docs

The beta docs state few constraints. Each constraint below is marked with where it comes from: **Graph** when the docs state it, and **opentide** when opentide adds it for the shape of the YAML. Where the docs state nothing, the field says so and static validation checks only the type.

### `schedule` (DefenderSchedule)

| Field | Type | Required | Default | Graph | Description |
|-------|------|----------|---------|-------|-------------|
| `frequency` | string | yes | — | `schedule.frequency` | `NRT`, `<n>H`, or `<n>D`, `n` a positive integer without a leading zero. |
| `lookback` | string | optional | null | `schedule.lookback` | **Beta-only.** `<n>H` or `<n>D`. Omitted, Defender derives the lookback from the frequency; an update then sends the one Defender applies, when it has one ([Request body](#request-body)). |

- **Graph:** `frequency` is an ISO 8601 duration, and near real time is a zero frequency. `lookback` "must be at least **frequency**" and is "not supported for near-real-time rules with a zero frequency".
- **Graph, observed:** a lookback past 30 days is refused when the rule is enabled, not when it is created: `P31D` at `PT1H` was created (`201`) and refused at its enable (`400`) on a production tenant on 2026-12-11, "Lookback must be between 5 and 43200 minutes, must be greater than or equal to the frequency …, and near-real-time (NRT) rules (frequency 0) must not specify a lookback." 43,200 minutes is 30 days (`30D`, `720H`). Of the three conditions, opentide checks the upper bound, "at least the frequency", and "none with NRT"; the lower bound of 5 minutes is below the shortest `<n>H`.
- **Graph, observed:** frequencies outside the ones Microsoft documents are accepted. `PT2H`, `PT6H` and `P2D` on a query that reads a Defender XDR table were created and enabled (`200`) on 2026-12-11, each stored as `period: Custom` with the lookback sent, and `PT1H` with a lookback of `P7D` was stored as sent. Static validation therefore limits a frequency to its form only ([`microsoft_defender_frequency`](#constraints)).
- **Graph, unstated:** which frequencies Graph accepts beyond those probed. Defender's answer at deploy decides ([RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md#unresolved-questions), question 7).
- **Defender docs:** Microsoft's [custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) page (read 2026-11-30) says a rule runs every 24 hours, 12 hours, 3 hours, or hour, or continuously (NRT), and that a custom frequency "is available if the rule is based only on data that is ingested to Microsoft Sentinel". For a rule that includes Defender XDR data, "a fixed lookback period is applied depending on the rule frequency": 30 days at `24H`, 48 hours at `12H`, 12 hours at `3H`, and four hours at `1H`. Graph accepts another value (the previous item), so nothing warns of one: `microsoft_defender_xdr_schedule`, the warning 1.2 reported for it, is retired and never reported. A continuous rule's query gets `microsoft_defender_nrt_query` where it breaks the page's NRT conditions ([Query checks](#query-checks)).
- **opentide:** the `<n>H` and `<n>D` shorthand. It is sent as an ISO 8601 duration:

| Written | Sent |
|---------|------|
| `NRT` (`frequency` only) | `PT0S` |
| `<n>H` | `PT<n>H` (`1H` → `PT1H`) |
| `<n>D` | `P<n>D` (`1D` → `P1D`) |

`24H` and `1D` are the same duration; `24H` is sent as `PT24H`. For the comparison of `lookback` with `frequency`, `1D` is `24H`.

### `alert` (DefenderAlert)

| Field | Type | Required | Default | Graph | Description |
|-------|------|----------|---------|-------|-------------|
| `title` | string | optional | rule `name` | `alertTemplate.title` | Alert title. No Graph constraint. |
| `description` | string | optional | rule `description` | `alertTemplate.description` | Alert description. No Graph constraint. |
| `severity` | string | optional | `response.alert_severity`, else `Medium` | `alertTemplate.severity` | `Informational`, `Low`, `Medium`, `High`, or `Critical`, sent lower-cased; `Critical` is sent as `high`. |
| `recommendation` | string | optional | null | `alertTemplate.recommendedActions` | Recommended actions text. When unset, a create omits it and an update sends `""` ([Unset keys](#unset-keys)). No Graph constraint. |
| `techniques` | list[string] | optional | null | `alertTemplate.tactics` | MITRE ATT&CK technique or sub-technique ids (`T1528`, `T1059.001`). An empty list counts as unset. Left out, the techniques of the rule's objective are used. Sent grouped by tactic ([ATT&CK](#attck)). |
| `custom_details` | map[string, string] | optional | null | `alertTemplate.customDetails` | Alert custom details: detail name to result column. Unset: not sent on create, `{}` on update. |
| `grouping` | string | optional | null | `alertTemplate.eventGroupingKind` | **Beta-only.** `alert_per_event` (sent as `alertPerEvent`) or `single_alert` (`singleAlert`). `single_alert` groups the events of one run into one alert; it does not merge alerts across runs. Omitted, Defender creates one alert per event. |

- **Graph:** `alertTemplate.severity` is `informational`, `low`, `medium`, or `high`. `eventGroupingKind` is `alertPerEvent` or `singleAlert`; its `unknownFutureValue` is not a request value ("Don't use `unknownFutureValue` in requests").
- **opentide:** `severity` takes opentide's severity names, `Critical` included, and maps them onto Graph's four.
- **opentide:** with no `grouping`, deploy sends `eventGroupingKind: alertPerEvent`, the kind Graph documents as the default, so a `grouping` removed from the block returns the rule to one alert per event ([Request body](#request-body)).
- **Graph, observed:** 21 custom details were refused when the rule was created (`400`, "customDetails cannot contain more than 20 entries (received 21).") on a production tenant on 2026-12-11; 20 were accepted at create and at enable. Which names Graph accepts is not documented. A `custom_details` name is a non-blank string (**opentide**), and a value is a [column name](#column-names).
- **Defender docs:** the [custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) page (read 2026-11-26) says "Each rule is limited to up to 20 key-value pairs of custom details", that the details and their values in one alert are limited to 4 KB, past which "the whole custom details array is dropped from the alert", and that a dynamic `title` or `description` can "reference up to three columns in each field" as `{{Column}}`. Graph enforces the first and the third (the previous item and the next); they are constraints, `microsoft_defender_custom_details_limit` and `microsoft_defender_placeholder_limit` ([Constraints](#constraints)). The 4 KB limit is on the values too, known only when the rule runs, so only the names are checked.
- **Graph, observed:** four distinct `{{Column}}` placeholders in the title or the description were created (`201`) and refused when the rule was enabled (`400`): "Dynamic properties in alertTitle and alertDescription must not exceed 3 fields." (2026-12-11).

### ATT&CK

The alert's `tactics` are derived, never written. The technique ids are `alert.techniques` when it is set and not empty, and the techniques of the rule's objective (through `detection_model`) otherwise; the two are never merged.

1. Keep Enterprise techniques only. An id missing from the bundled `att&ck` vocabulary, or whose vocabulary name starts with `Mobile : ` or `Industrial : `, is left out, and deploy warns naming it.
2. Each id yields its parent technique (the id before `.`, or the id itself) and, for a sub-technique, the sub-technique.
3. Map each id's `tide.vocab.stages` to Graph tactics with the table below. A sub-technique uses its own stages. A stage outside the table emits no tactic.
4. Emit one `mitreTactic` per tactic, in table order: `{"tactic": <tactic>, "techniques": [...]}`. Under it, one `mitreTechnique` per parent technique, sorted by id: `{"technique": "T1059", "subTechniques": ["T1059.001"]}`, its sub-techniques sorted. `subTechniques` is omitted when empty. A parent named only through a sub-technique is listed under the sub-technique's tactics.
5. With no technique left, `tactics` is not sent.

| `att&ck` stage | Graph `tactic` |
|----------------|----------------|
| Reconnaissance | `Reconnaissance` |
| Resource Development | `ResourceDevelopment` |
| Initial Access | `InitialAccess` |
| Execution | `Execution` |
| Persistence | `Persistence` |
| Privilege Escalation | `PrivilegeEscalation` |
| Stealth, Defense Impairment, Defense Evasion (legacy) | `DefenseEvasion` |
| Credential Access | `CredentialAccess` |
| Discovery | `Discovery` |
| Lateral Movement | `LateralMovement` |
| Collection | `Collection` |
| Command and Control | `CommandAndControl` |
| Exfiltration | `Exfiltration` |
| Impact | `Impact` |

ATT&CK v19 renamed Defense Evasion (TA0005) to Stealth and split Defense Impairment (TA0112) out of it. Defender's tactic list predates the split, so both are sent as `DefenseEvasion`, as Sentinel does. When one technique has both stages, they yield a single `DefenseEvasion` entry.

There is no `alert.tactics` key. Graph nests techniques inside tactics, and the vocabulary already records each technique's tactics, so a separate list could only repeat the techniques or contradict them. The docs give no list of tactic values (`mitreTactic.tactic` is documented with the example `Exploit`) ([question 4](../../rfcs/0021-defender-graph-beta-detection-rules.md#unresolved-questions)).

### Column names

Every value that names a result column (entity mappings, action targets, custom details) is the column as the query's output spells it (`DeviceId`), and is sent verbatim. Deploy MUST NOT change its case. The docs say only that it is the "name of the detection query column". A `{{Column}}` placeholder in `alert.title` or `alert.description` also names a result column. Static validation requires a non-blank string (`microsoft_defender_column`). Whether the column exists in the query's output is checked offline, when the query's output can be inferred, by `microsoft_defender_column_not_in_output` ([Query checks](#query-checks)), and by Defender at deploy.

### `entities` (DefenderEntities)

Each key is an entity kind and holds a list of mappings. A mapping is a map from field to [column name](#column-names). Each field is sent as the Graph property in the table, under `alertTemplate.entityMappings.<Graph kind>`. A create sends only the kinds the block maps, and no `entityMappings` when it maps none. An update sends every kind, in the table's order, an unmapped one as `[]` ([Request body](#request-body)).

A field's YAML key is its Graph property without the `Column` suffix, in snake_case.

| Kind | Graph kind | Fields (YAML → Graph property) |
|------|------------|--------------------------------|
| `hosts` | `hosts` | `device_id` → `deviceIdColumn`, `name` → `nameColumn`, `dns_domain` → `dnsDomainColumn`, `netbios_name` → `netBiosNameColumn`, `nt_domain` → `ntDomainColumn` |
| `accounts` | `accounts` | `aad_user_id` → `aadUserIdColumn`, `sid` → `sidColumn`, `upn` → `upnColumn`, `upn_suffix` → `upnSuffixColumn`, `name` → `nameColumn`, `nt_domain` → `ntDomainColumn`, `dns_domain` → `dnsDomainColumn` |
| `mailboxes` | `mailboxes` | `primary_address` → `primaryAddressColumn` |
| `files` | `files` | `name` → `nameColumn`, `sha1` → `sha1Column`, `sha256` → `sha256Column` |
| `processes` | `processes` | `sha1` → `sha1Column`, `sha256` → `sha256Column` |
| `ips` | `ips` | `address` → `addressColumn`, `scope` → `scopeColumn` |
| `urls` | `urls` | `address` → `addressColumn` |
| `dns` | `dns` | `domain_name` → `domainNameColumn`, `host_ip_address` → `hostIpAddressColumn`, `server_ip` → `serverIpColumn` |
| `registry_values` | `registryValues` | `key` → `keyColumn`, `value_name` → `valueNameColumn` |
| `mail_messages` | `mailMessages` | `network_message_id` → `networkMessageIdColumn`, `recipient` → `recipientColumn`, `sender` → `senderColumn`, `subject` → `subjectColumn` |
| `mail_clusters` | `mailClusters` | `query` → `queryColumn`, `source` → `sourceColumn` |
| `cloud_applications` | `cloudApplications` | `app_id` → `appIdColumn`, `name` → `nameColumn` |
| `oauth_applications` | `oAuthApplications` | `oauth_app_id` → `oAuthAppIdColumn` |
| `security_groups` | `securityGroups` | `object_id` → `objectIdColumn`, `sid` → `sidColumn`, `distinguished_name` → `distinguishedNameColumn` |
| `azure_resources` | `azureResources` | `resource_id` → `resourceIdColumn` |
| `amazon_resources` | `amazonResources` | `amazon_resource_id` → `amazonResourceIdColumn` |
| `google_cloud_resources` | `googleCloudResources` | `full_resource_name` → `fullResourceNameColumn` |

These are all seventeen kinds of Graph's `entityMappingConfiguration`. Defender for Endpoint tables yield hosts, accounts, files, processes, ips, urls, and registry values. The other kinds come from the Defender for Office 365, Identity, and Cloud Apps tables that the same custom detection reads.

- **Graph, unstated:** which fields a mapping needs to resolve an entity, whether a rule needs one mapping, and which kinds a tenant without the other Defender products surfaces ([question 6](../../rfcs/0021-defender-graph-beta-detection-rules.md#unresolved-questions)). Static validation limits a mapping to four fields and requires only the fields Graph has been seen to require, or documents ([Entity identifiers](#entity-identifiers)).
- **opentide:** a mapping has at least one field, because an empty mapping maps nothing. A block with no mapping gets the advisory `microsoft_defender_no_entities`.

### Entity identifiers

What Graph requires of each kind's mapping beyond one of its fields, and, for the impacted assets (`hosts`, `accounts`), the fields that identify the device or user. Graph checks a rule's mappings when it creates the rule and each time it enables it, but not on an update to a disabled rule; whether it checks a rule created disabled is not confirmed. So a disabled rule with a mapping Graph refuses can sit in the tenant and fail on the deploy that enables it ([opentide#1884](https://github.com/opentidehq/opentide/issues/1884)).

A mapping sets at most four identifier fields, as `microsoft_defender_entity_identifier` (an error): Graph maps between one and four identifiers to an entity and refuses a rule whose mapping has more, when it enables the rule. A required field is enforced the same way, only when Graph has been seen to refuse a mapping without it (**observed**) or the docs state it (**documented**): an error that blocks a deploy Graph would accept is worse than a missed one. No kind has such a field now. **One field**: the kind has one field, which every mapping names already. **Accepted**: Graph was seen to accept a mapping that sets less than the kind's identifiers. **Unprobed**: nothing published or observed says Graph requires more than one of the kind's fields, so there is no rule until a tenant probe records one. The sources were last checked on 2026-12-11.

| Kind | Required field (Graph identifier, property) | Source | Impacted-asset identifiers |
|------|---------------------------------------------|--------|----------------------------|
| hosts | none | unprobed | `device_id` (`DeviceId`); `name` (`DeviceName`, `RemoteDeviceName`); `netbios_name` + `nt_domain`; `netbios_name` + `dns_domain` |
| accounts | none | unprobed | `aad_user_id` (`AccountObjectId`); `sid` (`AccountSid`, `InitiatingProcessAccountSid`); `upn` (`AccountUpn`, `InitiatingProcessAccountUpn`); `name` + `upn_suffix`; `name` + `nt_domain`; `name` + `dns_domain` |
| mailboxes | none | one field | — |
| files | none | unprobed | — |
| processes | none | unprobed | — |
| ips | none | unprobed | — |
| urls | none | one field | — |
| dns | none | unprobed | — |
| registry_values | none | accepted | — |
| mail_messages | none | unprobed | — |
| mail_clusters | none | unprobed | — |
| cloud_applications | none | unprobed | — |
| oauth_applications | none | one field | — |
| security_groups | none | unprobed | — |
| azure_resources | none | one field | — |
| amazon_resources | none | one field | — |
| google_cloud_resources | none | one field | — |

- **Graph, observed:** a mapping with more than four identifier fields is created (`201`) and refused when the rule is enabled (`400`), on a production tenant on 2026-12-11: "Entity 'Machine' must be mapped with between 1 and 4 identifiers, but has 5." (`'User'` for `accounts`). Observed for 5, 6 and 7 fields; `hosts` has five fields and `accounts` seven, so only a mapping that names most of them breaks it. A mapping is counted by the fields it sets, whichever they are.
- **Graph, observed:** a `registryValues` mapping that sets `valueNameColumn` and no `keyColumn` was created (`201`) and enabled (`200`) on a production tenant on 2026-12-11. An earlier probe was refused: "Entity mapping for type 'RegistryValue' does not include a required identifier. Supported identifiers: RegKey | Name" ([opentide#1884](https://github.com/opentidehq/opentide/issues/1884)). The newer probe is the one that holds, so the spec 1.2 rule that a `registry_values` mapping MUST set `key` is dropped, and a mapping with `value_name` alone is valid. Microsoft Sentinel's [entity reference](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference) still calls Name without Key a weak identifier of a registry value; that is an advisory's ground, not a constraint's, and none is defined.
- **Defender docs, advised:** an impacted-asset identifier is one of the result columns the custom detection rule wizard maps to an impacted device or user by itself, each "a strong identifier for an impacted asset" ([custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules), the columns in brackets), or a strong combination of Sentinel's [entity reference](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference) (`+`, every field set). Neither page says Graph refuses a mapping that sets none, so such a mapping gets the warning `microsoft_defender_impacted_asset_identifier`, never an error ([Advisories](#advisories)).

### `actions` (DefenderActions)

Each key is an automated action and holds a list of targets. Each target is sent under `detectionAction.automatedActions.<Graph action>`. A create sends only the actions the block sets, and no `automatedActions` when it sets none. An update sends every action, in the table's order, an unset one as `[]` ([Request body](#request-body)).

| Action | Graph action | Target fields (YAML → Graph property) |
|--------|--------------|---------------------------------------|
| `isolate_devices` | `isolateDevices` | `device_id` → `deviceIdColumn`, `isolation_type` → `isolationType` |
| `collect_investigation_packages` | `collectInvestigationPackages` | `device_id` → `deviceIdColumn` |
| `run_antivirus_scans` | `runAntivirusScans` | `device_id` → `deviceIdColumn` |
| `initiate_investigations` | `initiateInvestigations` | `device_id` → `deviceIdColumn` |
| `restrict_app_executions` | `restrictAppExecutions` | `device_id` → `deviceIdColumn` |
| `allow_files` | `allowFiles` | `sha1` → `sha1Column`, `sha256` → `sha256Column`, `device_groups` → `deviceGroupNames` |
| `block_files` | `blockFiles` | `sha1` → `sha1Column`, `sha256` → `sha256Column`, `device_groups` → `deviceGroupNames` |
| `stop_and_quarantine_files` | `stopAndQuarantineFiles` | `device_id` → `deviceIdColumn`, `sha1` → `sha1Column` |
| `disable_users` | `disableUsers` | `account_sid` → `accountSidColumn` |
| `force_user_password_resets` | `forceUserPasswordResets` | `account_sid` → `accountSidColumn` |
| `mark_users_as_compromised` | `markUsersAsCompromised` | `account_object_id` → `accountObjectIdColumn` |
| `soft_delete_emails` | `softDeleteEmails` | `network_message_id` → `networkMessageIdColumn`, `recipient` → `recipientColumn` |
| `hard_delete_emails` | `hardDeleteEmails` | same as `soft_delete_emails` |
| `move_emails_to_deleted_items` | `moveEmailsToDeletedItems` | same as `soft_delete_emails` |
| `move_emails_to_inbox` | `moveEmailsToInbox` | same as `soft_delete_emails` |
| `move_emails_to_junk` | `moveEmailsToJunk` | same as `soft_delete_emails` |

Fields ending in `…Column` take a [column name](#column-names). These are all sixteen actions of Graph's `automatedActionSet`.

- **Graph:** `isolation_type` is `full` or `selective` (`isolationType`; its `unknownFutureValue` is not a request value). `device_groups` is a list of device group names ("String collection"). Omitted, the file action applies to every device group.
- **Graph, unstated:** which target fields an action needs. Static validation does not require any particular field.
- **opentide:** an action holds a non-empty list, and a target has at least one field and only its action's fields. `device_groups`, when set, is a non-empty list of non-blank names.

### `scope` (DefenderScope)

| Field | Type | Required | Graph | Description |
|-------|------|----------|-------|-------------|
| `device_groups` | list[string] | yes | `detectionAction.organizationalScope.deviceGroups` | Device group names. |

With no `scope`, the rule applies to every device: a create sends no `organizationalScope`, an update sends `{"deviceGroups": []}` ([Request body](#request-body)).

- **Graph:** a "String collection" of device group names.
- **opentide:** non-empty, with no blank name. An empty scope would mean no device, which is never the intent.

### `incident` (DefenderIncident)

**Beta-only.**

| Field | Type | Required | Graph | Description |
|-------|------|----------|-------|-------------|
| `exclude_from_correlation` | boolean | yes | `detectionAction.incidentConfiguration.isExcludedFromIncidentCorrelation` | `true`: each alert opens its own single-alert incident. `false`: alerts may be correlated with related alerts (Defender's default). |

With no `incident`, deploy sends `isExcludedFromIncidentCorrelation: false`, Graph's default, so an `incident` removed from the block returns the rule to correlated alerts ([Request body](#request-body)).

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** KQL, after `query`: one `| where not((E1) or (E2))`, in `queryCondition.queryText`.
- **Operators:** all five. `=~`, `in~`, `contains`, `startswith` and `endswith` ignore case in KQL.
- **`raw`:** stages that keep rows (`| where …`), with `let`. The form before this version (`query`, `tenant`) is `exclusion_invalid`: see [Upgrade](../exclusions.md#upgrade).
- **Missing fields:** a missing string is empty and matches no condition. A number or an address can be null, and `not(null)` is null, which `where` drops: the comparison is in `coalesce(…, false)`, so the row stays. `ipv4_is_in_any_range` returns null for text that is not an IPv4 address. Sources: Microsoft Learn, [null values](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values) and [ipv4_is_in_any_range()](https://learn.microsoft.com/en-us/kusto/query/ipv4-is-in-any-range-function).
- **Fields:** a column of the query's result. `a.b` reads a property of a dynamic column, compared as text through `tostring()`.
- **Goldens:** [microsoft_defender.yaml](../../fixtures/exclusions/compiled/microsoft_defender.yaml).

### Beta API coverage

The beta custom detection API is opentide's contract. The deployer always uses the beta endpoint. The tables above model each writable property, and the table below lists every property they do not model, with the reason. [fixtures/platforms/microsoft-defender/graph-beta-properties.json](../../fixtures/platforms/microsoft-defender/graph-beta-properties.json) is a snapshot of the Properties tables of the beta docs for every type the API uses, read on 2026-11-25. A test fails when a property of the snapshot is neither modelled nor listed here.

#### Beta-only properties

Three modelled properties exist in beta only:

| Key | Graph property |
|-----|----------------|
| `schedule.lookback` | `schedule.lookback` |
| `alert.grouping` | `detectionAction.alertTemplate.eventGroupingKind` |
| `incident` | `detectionAction.incidentConfiguration` |

For information: every other property the block sends also exists, with the same name and shape, in Graph v1.0. Deploy sends `eventGroupingKind` and `incidentConfiguration` even when their key is unset ([Request body](#request-body)), so no request is a v1.0 request. opentide does not target v1.0.

#### Beta properties not modelled

| Graph property | Reason |
|----------------|--------|
| `detectionRule.id` | Set by deploy: the [rule id](#rule-id), `opentide-` and `metadata.uuid`. |
| `detectionRule.displayName` | Set by deploy: block `name`, else rule `name`. |
| `detectionRule.description` | Set by deploy: rule `description`. |
| `detectionRule.status` | Set by deploy: from the [deployment status](#deployment-status). |
| `detectionRule.createdBy` | Read-only. |
| `detectionRule.createdDateTime` | Read-only. |
| `detectionRule.lastModifiedBy` | Read-only. |
| `detectionRule.lastModifiedDateTime` | Read-only. |
| `detectionRule.detectorId` | Deprecated. |
| `detectionRule.isEnabled` | Deprecated: replaced by `status`. |
| `detectionRule.lastRunDetails` | Deprecated. |
| `queryCondition.queryText` | Set by deploy: `query` with the tenant's applicable [exclusions](#exclusions). |
| `queryCondition.lastModifiedDateTime` | Deprecated. |
| `ruleSchedule.nextRunDateTime` | Deprecated. |
| `ruleSchedule.period` | Deprecated: replaced by `frequency`. |
| `alertTemplate.tactics` | Set by deploy: derived from `alert.techniques` ([ATT&CK](#attck)). |
| `alertTemplate.category` | Deprecated: replaced by `tactics`. |
| `alertTemplate.impactedAssets` | Deprecated: replaced by `entityMappings`. |
| `alertTemplate.mitreTechniques` | Deprecated: replaced by `tactics`. |
| `mitreTactic.tactic` | Set by deploy ([ATT&CK](#attck)). |
| `mitreTactic.techniques` | Set by deploy ([ATT&CK](#attck)). |
| `mitreTechnique.technique` | Set by deploy ([ATT&CK](#attck)). |
| `mitreTechnique.subTechniques` | Set by deploy ([ATT&CK](#attck)). |
| `detectionAction.responseActions` | Deprecated: replaced by `automatedActions`. |
| `organizationalScope.scopeNames` | Deprecated: replaced by `deviceGroups`. |
| `organizationalScope.scopeType` | Deprecated: replaced by `deviceGroups`. |

Enum values not accepted:

| Enum value | Reason |
|------------|--------|
| `detectionRuleStatus.autoDisabled` | Set by Defender on a failing rule; deploy sends `enabled` or `disabled`. |
| `unknownFutureValue` (every enum) | Graph's evolvable-enum sentinel, never a request value. |

#### Properties the beta docs do not list

A tenant answers a `GET` with these properties, but the Graph beta reference does not list them, so they are outside the snapshot of the docs. Deploy never sends them, and the [stored rule comparison](#stored-rule-comparison) ignores them, whatever they hold. When the reference lists one, it moves to [Beta properties not modelled](#beta-properties-not-modelled) with its reason.

| Graph property | Observed |
|----------------|----------|
| `detectionRule.contentProvenance` | Returned on custom detection rules by a production tenant's `GET {base}` (2026-12, [opentide#3426](https://github.com/opentidehq/opentide/issues/3426)). Written by Graph; its value was not recorded. |

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code. Paths are under `configurations.microsoft_defender`.

| Code | Constraint | `field_path` |
|------|------------|--------------|
| `microsoft_defender_schema` | `schema`, when set, is `platform::microsoft_defender::1.0`. | `schema` |
| `microsoft_defender_frequency` | `schedule.frequency` is `NRT`, `<n>H`, or `<n>D`. | `schedule.frequency` |
| `microsoft_defender_lookback` | `schedule.lookback` is `<n>H` or `<n>D`, it is not set with `frequency: NRT`, it is not shorter than `frequency`, and it is not over 30 days (43,200 minutes; `31D` and `721H` are, `30D` is not). The last three are Graph's, checked when the rule is enabled. | `schedule.lookback` |
| `microsoft_defender_severity` | `alert.severity` is `Informational`, `Low`, `Medium`, `High`, or `Critical`. | `alert.severity` |
| `microsoft_defender_grouping` | `alert.grouping` is `alert_per_event` or `single_alert` (Graph's `eventGroupingKind`). | `alert.grouping` |
| `microsoft_defender_custom_details` | `alert.custom_details` is a map of non-blank names to strings. | `alert.custom_details` |
| `microsoft_defender_custom_details_limit` | `alert.custom_details` has at most 20 details, and its names alone take at most 4 KB (4096 bytes). Graph refuses 21 details when it creates the rule; the 4 KB is Defender's documented limit. | `alert.custom_details` |
| `microsoft_defender_placeholder_limit` | `alert.title` and `alert.description` each reference at most three distinct columns as `{{Column}}` (an identifier between the braces, no space). Graph refuses more when it enables the rule. | `alert.title` or `alert.description` |
| `microsoft_defender_entity_kind` | Every key of `entities` is a kind in the [entities](#entities-defenderentities) table. | `entities.<kind>` |
| `microsoft_defender_entity_mapping` | Every kind holds a list; every mapping is a map with at least one field, and every field is one of its kind's fields. | `entities.<kind>.<N>` |
| `microsoft_defender_entity_identifier` | A mapping sets at most four fields ([Entity identifiers](#entity-identifiers)); Graph refuses more when it enables the rule, "Entity 'Machine' must be mapped with between 1 and 4 identifiers". Graph's. A field set to a blank column is `microsoft_defender_column`'s. | `entities.<kind>.<N>` |
| `microsoft_defender_action_kind` | Every key of `actions` is an action in the [actions](#actions-defenderactions) table. | `actions.<action>` |
| `microsoft_defender_action_target` | Every action holds a non-empty list; every target is a map with at least one field and only its action's fields; `device_groups` is a non-empty list of non-blank names. | `actions.<action>.<N>` |
| `microsoft_defender_isolation_type` | `isolation_type` is `full` or `selective` (Graph's `isolationType`). | `actions.isolate_devices.<N>.isolation_type` |
| `microsoft_defender_column` | Every column name (entity field, action column, custom detail value) is a non-blank string. | the field |
| `microsoft_defender_scope` | `scope` is `{device_groups: [...]}`, a non-empty list of non-blank names. | `scope` |
| `microsoft_defender_incident` | `incident` is `{exclude_from_correlation: <boolean>}`. | `incident` |

### Advisories

Advisories are [warnings](../validation.md#platform-advisories): validation reports them under their code and never rejects the rule.

| Code | When | Why |
|------|------|-----|
| `microsoft_defender_no_entities` | The block maps no entity (`entities` unset, empty, or every kind empty). | The alert names no device, user, or mailbox, so it cannot be triaged or acted on by entity. |
| `microsoft_defender_impacted_asset_identifier` | A `hosts` or `accounts` mapping names only its kind's fields and sets none of the asset's [identifiers](#entity-identifiers) (an account's `name` alone, a host's `dns_domain` alone). On `entities.<kind>.<N>`. | The mapping may not tell Defender which device or user the alert is about. |

A block whose `entities` breaks a constraint gets no `microsoft_defender_no_entities`, and a mapping that breaks `microsoft_defender_entity_mapping` no `microsoft_defender_impacted_asset_identifier`: the constraint's finding says more. `opentide validate --strict` fails on both advisories, as on any other warning.

### Query checks

The block is also checked against what its query returns. The analysis engine infers the query's output offline, with no tenant: the columns after the query's last operator. When it cannot infer the output (a table or function it does not know, an `evaluate` plugin, several tabular statements), it reports nothing. Column names compare as KQL's do, case-sensitively. These findings go with the block's query: the `queries` check of `opentide validate` and `opentide lint`, and the editor, report them.

| Code | Severity | On | When |
|------|----------|----|------|
| `microsoft_defender_column_not_in_output` | error | the field | A [column](#column-names) the block names (an entity field, an action column, a custom detail value, a `{{Column}}` placeholder of `alert.title` or `alert.description`) is not a column of the query's output. The message names the output column it most likely means. When the query ends without setting its columns (no `project`, `summarize`, `distinct`, or `count` after which every column is known), the output is its tables' documented columns, which a table may outgrow, and only a near miss of one is reported. |
| `microsoft_defender_required_columns` | error | `query`, at its last operator | The output, with every column known, lacks a column a custom detection needs for the Defender XDR tables the query names: `Timestamp`; `DeviceId` and `ReportId` for a device table (`DeviceProcessEvents`, ...); `ObservationId` for an observation table; `ReportId` for the other Defender XDR tables but `AlertEvidence` and `AlertInfo`; and, unless the query reads a device table, a column that identifies the impacted asset (`AccountUpn`, `RecipientEmailAddress`, `DeviceName`, ...). Offline, only when the query names one of those tables: without one, the table family, and so the columns, are unknown. `opentide validate query --live` checks the same columns on what the tenant returns. |
| `microsoft_defender_column_type` | warning | the field | An entity field or action column is mapped from an output column whose type the engine knows is `dynamic`, `datetime`, `bool`, or `timespan`, none of which holds an identifier, a name, or an address. A number may (`ApplicationId`), and is not reported. |
| `microsoft_defender_unprojected_output` | note | `query`, at its last operator | The output has columns that nothing in the block names and a custom detection does not require. Defender derives entity mappings of its own from a rule's result columns, beyond the ones the block declares; they are stored on the rule, deploy never sees them, and Graph can later refuse them when the rule is enabled. The finding suggests the `\| project` to end the query with. |
| `microsoft_defender_nrt_query` | warning | the query text that breaks the condition | `schedule.frequency` is `NRT`, and the query breaks a condition Microsoft documents for a continuous query: it references a second table or one off the near real-time list, uses `join`, `union`, or `externaldata`, has a comment, or reads `EmailEvents`' `LatestDeliveryLocation` or `LatestDeliveryAction`. |

`opentide validate` fails on the two errors. `microsoft_defender_nrt_query` is reported by `opentide lint` and the editor, not by `opentide validate`. `opentide validate --strict` does not fail on `microsoft_defender_column_type`, which `opentide lint --strict` fails on, as on every warning. A note never fails a run.

### Rule id

The Defender rule id of a rule is `opentide-` followed by its `metadata.uuid`, canonical and lower-cased: `opentide-8f3c4a7e-1b2d-4c3e-9f0a-1234567890ab`, 45 characters. Every request that names a rule takes its id from here: the create body's `id`, and the `{id}` of the update, the disable, the delete, `--prune`, and the dry run's `api_request`.

- **Graph, observed:** Graph refuses a rule id that does not begin with a letter (HTTP 400), and a uuid begins with a digit ten times in sixteen. The bare uuid, which this spec gave before 1.2, failed most creates ([opentide#1886](https://github.com/opentidehq/opentide/issues/1886)).
- **opentide:** the prefix keeps the id a function of `metadata.uuid` alone, so the platform still needs no deployment state. A rule on the tenant under any other id (the bare uuid of opentide 1.0.0, a 0.x id, one created by hand) is not addressed: deploy does not update, disable, or delete it. If it holds the rule's display name or alert title, the create fails with `microsoft_defender_rule_conflict` ([Deploy](#deploy)). `opentide generate extract` imports a remote rule under its own `metadata.uuid` only when its id is exactly the one this section gives that uuid.

### Request body

Create and update send the same properties for the keys the block sets. Create adds `id`; update omits it. For a key the block leaves unset, an update sends an explicit value where a create sends nothing ([Unset keys](#unset-keys)).

| Graph property | Value |
|----------------|-------|
| `id` | the [rule id](#rule-id): `opentide-` and the lowercase canonical `metadata.uuid` (create only) |
| `displayName` | block `name`, else rule `name` |
| `description` | rule `description` |
| `status` | from the [deployment status](#deployment-status) |
| `queryCondition.queryText` | `query` compiled with the tenant's applicable [exclusions](#exclusions) |
| `schedule` | [`schedule`](#schedule-defenderschedule) |
| `detectionAction.alertTemplate` | [`alert`](#alert-defenderalert) with its defaults, `tactics` ([ATT&CK](#attck)), and `entityMappings` ([`entities`](#entities-defenderentities)). `eventGroupingKind` is always sent: `alertPerEvent` when `alert.grouping` is unset |
| `detectionAction.automatedActions` | [`actions`](#actions-defenderactions): on create when set, on update always |
| `detectionAction.organizationalScope` | [`scope`](#scope-defenderscope): on create when set, on update always |
| `detectionAction.incidentConfiguration` | [`incident`](#incident-defenderincident), always sent: `{"isExcludedFromIncidentCorrelation": false}` when `incident` is unset |

No property is sent as `null`. `eventGroupingKind` and `incidentConfiguration` are always sent, as the defaults Graph documents when their key is unset (`alertPerEvent`, "the default when omitted"; `isExcludedFromIncidentCorrelation` `false`). The deprecated Graph properties in [Beta properties not modelled](#beta-properties-not-modelled) MUST NOT be sent.

#### Unset keys

Graph's update keeps a property the request leaves out ("Existing properties that aren't included in the request body maintain their previous values"; for `isExcludedFromIncidentCorrelation`, "A `null` or omitted value leaves the existing setting unchanged"). A key removed from the block would then stay on the tenant. So an update (the `PATCH` of an active rule and of a DISABLEMENT) sends an explicit value for every property a key of the block can remove, and a removed key returns the rule to the default ([opentide#1891](https://github.com/opentidehq/opentide/issues/1891)):

| Unset key | Sent on update |
|-----------|----------------|
| `alert.grouping` | `eventGroupingKind: alertPerEvent` |
| `incident` | `incidentConfiguration: {"isExcludedFromIncidentCorrelation": false}` |
| an `entities` kind | `entityMappings.<Graph kind>: []`, every kind of the [table](#entities-defenderentities) in its order |
| an `actions` action | `automatedActions.<Graph action>: []`, every action of the [table](#actions-defenderactions) in its order |
| `alert.recommendation` | `recommendedActions: ""` |
| `alert.custom_details` | `customDetails: {}` |
| `scope` | `organizationalScope: {"deviceGroups": []}`: every device |
| `schedule.lookback` | the lookback Defender applies to the frequency (`PT4H` at `PT1H`, `PT12H` at `PT3H`, `PT48H` at `PT12H`, `PT720H` at `PT24H`), when the query reads a Defender XDR table ([`schedule`](#schedule-defenderschedule)); else not sent |

A create omits every value in this table but the first two: there is nothing on the tenant to reset. The lookback is not sent for a query that reads Microsoft Sentinel data only, at `NRT`, or at a frequency the Defender docs name no lookback for, because a value sent would pin what Defender derives. `tactics` (no technique from `alert.techniques` or the rule's objective) is not sent when unset, on update too; a value someone set for it on the tenant is reported by the [stored rule comparison](#stored-rule-comparison). Graph's reading of the empty values is the tenant test's check 3 ([RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md#unresolved-questions), question 3); whether its `PATCH` replaces or merges, the values reset what the block no longer sets.

The update and disable goldens carry these values, so a body that conforms equals them member for member, in the same order.

The goldens for the fixture rules are under [fixtures/platforms/microsoft-defender/](../../fixtures/platforms/microsoft-defender/).

### Deployment status

| Block status strategy | Graph `status` |
|-----------------------|----------------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | `enabled` |
| `DISABLEMENT` | `disabled` |
| `DELETION` | — (the rule is deleted) |
| `INERT` | — (not deployed) |

Defender sets `autoDisabled` on a rule that keeps failing. The next deploy of an enabled status sends `enabled` again.

### Tenant setup

Tenants are configured in `.opentide/configurations/platforms/microsoft_defender.toml`:

```toml
[platform]
enabled = true
name = "Microsoft Defender"

[[tenants]]
name = "contoso"
description = "Contoso production tenant"
strategies = ["PREVIEW", "RELEASE"]
[tenants.setup]
ssl = true
tenant_id = "$MDE_TENANT_ID"
client_id = "$MDE_CLIENT_ID"
client_secret = "$MDE_CLIENT_SECRET"
[tenants.parameters]
device_groups = ["Tier 0", "Servers", "Developer workstations"]
```

| `tenants.setup` field | Type | Required | Default | Meaning |
|-----------------------|------|----------|---------|---------|
| `tenant_id` | string | yes | — | Microsoft Entra ID tenant (directory) id. |
| `client_id` | string | yes | — | Application (client) id of the app registration. |
| `client_secret` | string | yes | — | Client secret of the app registration. SHOULD be a `$ENV` reference. Never written to output. |
| `ssl` | bool | no | `true` | Shared tenant setup: TLS verification. |

There is no URL key: the endpoint is fixed. `[tenants.parameters] device_groups` MAY list the tenant's device group names; deploy does not read it, and validation does not check `scope` against it.

**App registration.** One Entra ID app registration per tenant, with a client secret and these Microsoft Graph **application** permissions, admin consent granted:

| Permission | Needed for |
|------------|------------|
| `CustomDetection.ReadWrite.All` | deploy (`GET`, `PATCH`, `POST`, `DELETE`), `--prune`, the tenant check, `generate extract` |
| `ThreatHunting.Read.All` | `opentide validate query --live` and `opentide query` (`runHuntingQuery`) |

**Sign-in.** The client signs in with the client credentials grant at `https://login.microsoftonline.com/<tenant_id>/oauth2/v2.0/token`, scope `https://graph.microsoft.com/.default`, keeps the token until it is due for renewal, and sends it as `Authorization: Bearer <token>` with `Content-Type: application/json`. A `401` from Graph gets one new token and one resend. A refused sign-in fails the tenant; the run continues with the other tenants.

**Tenant check.** `opentide doctor --live` signs in and reads the first page of `GET {base}`, which writes nothing. `200` passes; any other answer fails the check with Graph's status.

### Deploy

Per rule and per tenant the run selected, with `{base}` = `https://graph.microsoft.com/beta/security/rules/detectionRules` and `{id}` the [rule id](#rule-id), `opentide-` and the lowercase canonical `metadata.uuid`:

| Strategy | Calls | Result |
|----------|-------|--------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | `GET {base}/{id}`. On `200`, nothing more when the stored rule is the body ([Stored rule comparison](#stored-rule-comparison)), else `PATCH {base}/{id}` with the body. On `404`, `POST {base}` with the body and `id`. | `unchanged`, `update`, or `create` after a `404`. |
| `DISABLEMENT` | `GET {base}/{id}`. On `200`, nothing more when the stored rule is the body (`status: disabled`), else `PATCH {base}/{id}` with it. On a `404` that is [the rule's not-found](#deploy), no create. | `unchanged` or `update`; `skipped` with `microsoft_defender_rule_absent` after a `404` that is the rule's not-found. Any other `404` to the `GET` or the `PATCH` fails the rule with `microsoft_defender_route_not_found`, nothing written: a rule that may still run is never skipped as absent. |
| `DELETION` | `DELETE {base}/{id}`. | `delete` on `204`; `skipped` ("already gone") on a `404` that is [the rule's not-found](#deploy), as [drift](#drift-read-back) reads `missing`. Any other `404` fails the rule with nothing removed: Microsoft Defender keeps no shard binding, and in a pull or merge request run the inflight id record's binding stays. |
| `INERT` | none | not deployed |

- Any answer to the `GET` other than `200` or `404` fails that rule on that tenant, and nothing is written: deploy MUST NOT fall through to the `PATCH`.
- A `PATCH` answered `404` (the rule was deleted after the `GET`) leads to the `POST`, as a `404` on the `GET` does; a DISABLEMENT's is `microsoft_defender_rule_absent` when it is the rule's not-found, and `microsoft_defender_route_not_found` otherwise.
- When it writes, the `microsoft_defender_rule_updated` event names the paths where the stored rule differed, in Graph's names (`changed`: `schedule.frequency, detectionAction.alertTemplate.entityMappings`). A path a `PATCH` does not reset (a property the update body omits when its key is unset, `tactics`, which someone set on the tenant) is named on every deploy until it is removed on the tenant: deploy shows the edit, it does not undo it.
- A `POST` answered `409` means the rule exists (a concurrent run created it). Deploy MUST send the `PATCH` once more and MUST NOT retry the `POST`.
- Graph also answers `409` when another rule holds the display name or the alert title ("A detection rule with this name, title, or rule ID already exists."), and keeps both reserved for a disabled rule too. When the `PATCH` sent after the `409` answers `404`, no rule has the id, so the `409` was such a rule: most often one an earlier opentide release created (under the bare uuid in 1.0.0, or in 0.x), or one created by hand. Deploy MUST then fail the rule on that tenant with `microsoft_defender_rule_conflict` and Graph's message, and MUST NOT retry. Any other answer to that `PATCH` is handled as the first `PATCH`'s would be.
- Any other non-2xx answer fails that rule on that tenant. Deploy continues with other tenants and rules and exits 1.
- A `404` on the `GET {base}/{id}` or the `PATCH` is the only signal that the rule is absent. Deploy MUST NOT list remote rules or match display names to find it.
- **The rule's not-found.** A `404` means the rule is missing only when its body is a JSON object whose `error.message` is a string that contains the rule id and does not contain `/` followed by the rule id, both compared case-insensitively. The request path ends in `/opentide-<uuid>`, so a route's `404` that echoes the request URI or path (ASP.NET's `No HTTP resource was found that matches the request URI '…'`, a proxy's HTML `The requested URL /beta/…/opentide-<uuid> was not found`) names the id after a `/` and is not the rule's not-found. A `404` with an HTML or other non-JSON body, or with no `error.message`, is never the rule's not-found. No particular `error.code` is required. Graph's wording is [unverified](#drift-read-back). The `DELETION`, the `DISABLEMENT` read and `PATCH`, [retire](#pull-request-staging) and [drift](#drift-read-back) read a `404` by this test.
- No create needs deployment state, so `deployment_state_ignored` and `deployment_state_unpersisted` never refuse a `microsoft_defender` create. A dry run writes nothing: with the tenant's credentials it sends only the `GET`, without them it makes no call ([Dry run](#dry-run)).
- `--prune` retires a deleted `microsoft_defender` rule by `DELETE {base}/{id}`, as Sentinel and Elastic do ([deployment.md](../deployment.md#retiring-deleted-rules)).

#### Errors and retries

- A connection that could not be made (DNS, refused, proxy tunnel, connect timeout) is retried for every method, up to three times, after 0.5 s, 1 s, and 2 s.
- A transient answer (`408`, `429`, `502`, `503`, `504`) is retried for `GET` and `DELETE` only, up to three times, honouring `Retry-After` up to 120 s. A `PATCH` or `POST` is sent once: Graph may have acted on it, and the next deploy's `PATCH` repairs the rule.
- A request not answered within 120 s is not sent again.
- Any other non-2xx answer to a rule call fails that rule on that tenant as `tenant_refused`, with the HTTP status and Graph's `error.message`.

#### Plan, dry run, and `--json`

| Output | Active status | `DISABLEMENT` | `DELETION`, `--prune` |
|--------|---------------|---------------|------------------------|
| Plan (text) | `create or update` | `disable` | `delete` |
| `--json` `changes[].action` | `upsert` | `disable` | `delete` |
| Dry run `api_request` | the `PATCH {base}/{id}` with its body | the same, `status: disabled` | the `DELETE {base}/{id}` |
| Dry run with credentials, `--json` `changes[].outcome` | `create`, `update`, or `unchanged` | `disable`, `unchanged`, or `absent` | not read |
| Dry run with credentials, plan (text) | `create`, `update`, or `unchanged`; an update's row adds `changes <changed>` | `disable`, `unchanged`, or `absent`; a disable's row adds `changes <changed>` | `delete` |
| Real run | `created`, `updated`, or `unchanged` | `disabled`, `unchanged`, or skipped (`microsoft_defender_rule_absent`) | `deleted`, or skipped ("already gone") |

`api_request` is always the write a real run would make: the `PATCH`, which a real run sends only when the stored rule differs. The `POST` a `404` leads to is not shown.

#### Dry run

`opentide deploy --dry-run` MUST NOT send a write (`PATCH`, `POST`, or `DELETE`) to any tenant. What else it sends depends on the tenant's credentials:

- **Without credentials** (any `$NAME` the tenant's `setup` names is unset), the dry run makes no call. Its plan shows the action and `api_request` of each rule, with no `outcome`, and its warnings name the unset variables.
- **With credentials** (every `$NAME` the tenant's `setup` names is set), the dry run signs in once per tenant and sends `GET {base}/{id}` for each rule of an active status or a `DISABLEMENT` the plan sends to that tenant, one at a time in plan order. It compares the answer with the rule's update body as [Deploy](#deploy) does ([Stored rule comparison](#stored-rule-comparison)) and reports, per rule and tenant, what a real run would do:

  | Answer to the `GET` | Active status | `DISABLEMENT` |
  |---------------------|---------------|---------------|
  | `404` | `create` | `absent` (a real run warns `microsoft_defender_rule_absent`) |
  | `200`, the stored rule is the body | `unchanged` | `unchanged` |
  | `200`, the stored rule differs | `update`, with `changed` | `disable`, with `changed` |

  `changed` lists the paths a write would replace, in Graph's names, as the real run's `microsoft_defender_rule_updated` event does: `--json` gives them as a list on the rule's `changes[]` row, and the plan (text) on the rule's row (`changes schedule.frequency, detectionAction.alertTemplate.entityMappings`). A `DELETION`, and a rule `--prune` retires, are not read.
- The `GET` is retried as [Errors and retries](#errors-and-retries) says: it is idempotent. A read that fails (a sign-in Entra ID refuses, a connection that could not be made, or any answer other than `200` or `404`) writes nothing and does not fail the dry run: the rule's row keeps its action with no `outcome`, and the dry run warns `microsoft_defender_rule_unread` with the tenant, the rule id, and Graph's status and message. A failed sign-in warns once for the tenant, and none of its rules is read.
- The plan's counts (`summary`, the outcome line) stay those of the actions: an `unchanged` rule is still counted as the plan's `upsert` or `disable`.
- The reads need the permission the deploy has (`CustomDetection.ReadWrite.All`). Deploy MUST NOT list the tenant's rules to answer a dry run: each rule is read by its id.

#### Stored rule comparison

The stored rule is the `GET {base}/{id}` answer; the body is the update body ([Request body](#request-body)). The tenant holds the rule as the body has it when both hold:

1. Every member the body sends has the same value in the stored rule, compared member by member through nested objects. A list is the same items in the same order. A number is compared by its value. `schedule.frequency` and `schedule.lookback` are compared as durations, by their seconds: Graph stores 24 hours as `P1D` and near real time as `PT0S`. A member the stored rule lacks matches an empty value sent (`null`, `false`, `""`, `[]`, `{}`).
2. Every member of the stored rule the body does not send is empty, or is one Graph writes itself:
   - `id`, `createdBy`, `createdDateTime`, `lastModifiedBy`, `lastModifiedDateTime`, and the deprecated `detectorId`, `isEnabled`, and `lastRunDetails`;
   - the [properties the beta docs do not list](#properties-the-beta-docs-do-not-list) (`contentProvenance`);
   - `schedule.period` and `schedule.nextRunDateTime`, and `schedule.lookback` when the body sends none (Graph stores the lookback it fixes for the frequency);
   - `queryCondition.lastModifiedDateTime`;
   - `detectionAction.alertTemplate.impactedAssets`, which Graph mirrors from `entityMappings`, and the deprecated `category` and `mitreTechniques` beside it.

Anything else counts as a difference, so a value the comparison cannot read leads to a `PATCH`, as before 1.3, never to a skipped write. These forms were observed on a production tenant by read-only checks ([opentide#3403](https://github.com/opentidehq/opentide/issues/3403), [opentide#3404](https://github.com/opentidehq/opentide/issues/3404)). [rule-microsoft-defender.get.api.json](../../fixtures/platforms/microsoft-defender/rule-microsoft-defender.get.api.json) is the fixture rule's update as Graph stores it, server members illustrative: it compares as unchanged with [rule-microsoft-defender.update.api.json](../../fixtures/platforms/microsoft-defender/rule-microsoft-defender.update.api.json).

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run. Microsoft Defender needs no lookup and no adoption: the address of the rule is derived from the rule, the detection-rule id `opentide-` and the lower-case `metadata.uuid` ([rule id](#rule-id)), which every create, update, disable, and delete of [Deploy](#deploy) already uses. A rerun, or a second open change that deploys the same rule to the tenant, therefore addresses the same remote rule and never creates a second one. Deploy MUST NOT list the tenant's rules to find a rule it created earlier. The [deploy decisions](../deployment-state.md#deploy-decisions) that need a marker lookup (adoption, row 3b) do not apply: there is no binding that can go stale.

**The inflight id record.** A pull or merge request run that created or updated the rule on a tenant records the derived address, the detection-rule id `opentide-<uuid>`, in `.opentide/inflight/deployment/<uuid>.json` under `platforms.microsoft_defender.<tenant>`, and under `changes.microsoft_defender.<tenant>` the change that holds it ([inflight id record](../deployment-state.md#inflight-id-record)). It does so, so that `opentide deploy retire-staging` can remove the staging copy of a change that closed, under this rule: on a tenant that only a `PREVIEW` run reaches, the address is always recorded, because the record is that tenant's state; on a tenant that accepts `RELEASE`, it is recorded only when production does not deploy that address there (a new rule, or a renamed address until the change merges). A run with no change metadata, and a dry run, write no record. The platform keeps no shard binding, so the record is never read to find the rule: it is read only by retire.

**Retiring a closed pull request.** `retire-staging` removes the closed (unmerged) change from every list that names it. When no open change and no merged change holds the binding, the rule is deleted on the tenant, whether or not the default branch holds it, after the ownership check below, and never when a shard, or another record's binding or `displaced` or `duplicates` entry, binds the address; the binding is then removed. On a tenant that accepts `RELEASE`, retire also never deletes an address the fetched default-branch tip would deploy there (a rule on the tip that targets this platform and tenant with the same address). A failed ownership check leaves, it never fails: when a shard or another record binds the address, when the platform's own check below fails, or when the tip would deploy the address, retire leaves the rule, removes this record's binding, and logs `staging_retired` as left. `staging_retire_failed` is only for a delete the vendor refused or an answer retire cannot read. Limitation: unmerged content left on a tenant that deploys by both strategies is overwritten at that rule's next production deploy, as on any both-strategies tenant today. A binding that still lists a merged change is kept ([deployment state](../deployment-state.md#closed-without-merging)); on a tenant that accepts `RELEASE` the production fold removes it, because production deploys that address. A binding still held by another open or merged change deletes nothing. Retire never writes a shard. The scheduled run is a sweep over every record: it also retires a `PREVIEW`-only tenant's binding whose rule the default branch tip no longer holds, or no longer targets at that platform or tenant, and that no open change lists. For a binding that qualifies, `retire-staging` sends, with the tenant's credentials, `DELETE https://graph.microsoft.com/beta/security/rules/detectionRules/{id}` with `{id}` the recorded id (`204`). It sends no read first. A `404` counts as deleted only when it is [the rule's not-found](#deploy) for the recorded id, as the [drift read-back](#drift-read-back) reads a missing rule (`missing`). Any other `404`, a route's (even one that echoes the path, and so the id) or one that is not JSON, is `staging_retire_failed` (error, exit 1) and keeps the binding. The deploy `DELETION` reads a `404` the same way. The `DELETE` is retried as [Errors and retries](#errors-and-retries) says. Any other answer is `staging_retire_failed` (error, exit 1) and keeps the binding, with the closed change in its list, so the next run retries it.

**Ownership before delete.** The id is opentide's own namespace: `opentide-` and the record's `object_uuid`, the one id deploy addresses ([rule id](#rule-id)). Retire MUST send the `DELETE` only to an id equal to `opentide-` and the record's lower-case `object_uuid`, and MUST NOT delete a rule under any other id, whatever its display name. A binding whose value is not that id is never deleted: retire leaves the rule, removes this record's binding, and logs `staging_retired` as left, with a message that the object was not proven opentide's. No read is needed, because Graph holds no other opentide object under that id.

**Not verified.** That a rule created or updated under a pull-request run's credentials is deleted by the same credentials with `CustomDetection.ReadWrite.All` (the permission the deploy has), and the `204` answer to the `DELETE`, which are the Graph reference's and the `DELETION` path's; no live tenant has been run through a retire. Graph's display name and alert title stay reserved while a rule exists, so a staging copy that a retire has not yet removed can make another rule's create fail with `microsoft_defender_rule_conflict` ([Deploy](#deploy)); that is the reason a failed retire keeps its binding for retry.

### Diagnostics

| Code | Level | Raised by | Meaning |
|------|-------|-----------|---------|
| `microsoft_defender_rule_absent` | warning | deploy | `DISABLEMENT` found no rule with the rule id on the tenant. Nothing is created. |
| `microsoft_defender_rule_unread` | warning | deploy `--dry-run` | A dry run with credentials could not read the rule on the tenant (a refused sign-in, no connection, or an answer other than `200` or `404` to its `GET`): the plan shows the write without what it would change ([Dry run](#dry-run)). Nothing is written, and the dry run does not fail. |
| `microsoft_defender_route_not_found` | error | deploy | Under `DISABLEMENT`, the `GET` or the `PATCH` answered a `404` that is not [the rule's not-found](#deploy) (a route's, or not JSON): the rule may still run, so it is not skipped as absent. Nothing is written; the rule fails on that tenant. |
| `microsoft_defender_rule_conflict` | error | deploy | Graph answered a create `409` and no rule has the rule id: another rule most likely holds the display name or the alert title ([Deploy](#deploy)). The rule fails on that tenant; delete that rule in the Defender portal, or rename both its name and its alert title, then deploy again. |

Every code carries the platform identifier, `microsoft_defender_`, as every other platform's codes do (`google_secops_`, `bitdefender_`).

### Query validation

`opentide validate query --platform microsoft_defender --live` runs the compiled query against the tenant's advanced hunting. It sends no detection rule.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** Graph beta `GET /security/rules/detectionRules/opentide-<uuid>` ([rule id](#rule-id)).
- **Not found.** A `404` that is [the rule's not-found](#deploy) is `missing`. Any other `404` is `not_reached`.
- **Answer.** The detection rule. The members Graph writes itself are ignored. Tactics are compared as a set, by both deploy and drift. `status: autoDisabled` is a difference at `status`, unless the rule is expected disabled.
- **Disablement.** Under `DISABLEMENT`, a rule that is absent or held disabled is in sync.
- **Unverified.** Graph's wording of a missing rule's `404`.

The fixtures of this read-back are synthetic: no recorded Graph answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields and external ids
- [deployment-state.md](../deployment-state.md) — Microsoft Defender keeps no shard
- [deployment.md](../deployment.md) — strategies and retirement
- [visibility.md](../visibility.md) — `system = "microsoft_defender"` log sources
- [rule-1.1.md](../objects/rule-1.1.md) — parent object
- [sentinel-1.0.md](sentinel-1.0.md) — shared KQL exclusion shape, tactic folding
- [validation.md](../validation.md) — advisories and KQL query validation
- [RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md) — the proposal

## Defaults & overrides

| Field | Default |
|-------|---------|
| `alert.title` | rule `name` at deploy |
| `alert.description` | rule `description` at deploy |
| `alert.severity` | `response.alert_severity`, else `Medium`, at deploy |
| `alert.techniques` | the techniques of the rule's objective |
| `schedule.lookback` | not sent on create: Defender derives it from the frequency; on update, the one Defender applies to the frequency for a Defender XDR query ([Unset keys](#unset-keys)) |
| `alert.grouping` | `alert_per_event`, sent as `eventGroupingKind: alertPerEvent` |
| `incident` | `exclude_from_correlation: false`, sent as `isExcludedFromIncidentCorrelation: false`: alerts may be correlated |
| `scope` | every device: not sent on create, `deviceGroups: []` on update |
| Graph API | beta, always |

There is no setting that changes the Graph API version. Tenants are configured in `.opentide/configurations/platforms/microsoft_defender.toml`.

## Examples

**Minimal block.** Only `query` and `schedule.frequency` are required. Every other value has a deploy-time default or is not sent; the one `hosts` mapping keeps the advisory `microsoft_defender_no_entities` away.

```yaml
configurations:
  microsoft_defender:
    enabled: true
    status: STAGING
    query: |
      DeviceProcessEvents
      | where FileName =~ "powershell.exe" and ProcessCommandLine has "-enc"
      | project Timestamp, ReportId, DeviceId, DeviceName
    schedule:
      frequency: 1H
    entities:
      hosts:
        - device_id: DeviceId
```

**First example.** Beta-only keys, entities, an action, and a scope:

```yaml
configurations:
  microsoft_defender:
    enabled: true
    schema: platform::microsoft_defender::1.0
    status: STAGING
    query: |
      DeviceProcessEvents
      | where FileName =~ "powershell.exe" and ProcessCommandLine has "-enc"
    schedule:
      frequency: 1H
      lookback: 4H  # beta-only
    alert:
      title: Encoded PowerShell
      severity: High
      techniques: [T1059.001, T1078.004]
      custom_details:
        CommandLine: ProcessCommandLine
      grouping: single_alert  # beta-only
    entities:
      hosts:
        - device_id: DeviceId
          name: DeviceName
      accounts:
        - sid: AccountSid
          name: AccountName
          nt_domain: AccountDomain
    actions:
      isolate_devices:
        - device_id: DeviceId
          isolation_type: full
    scope:
      device_groups: [Tier 0]
    incident:  # beta-only
      exclude_from_correlation: true
```

With the `alert.techniques` above, the alert's `tactics` are `InitialAccess`, `Execution`, `Persistence`, `PrivilegeEscalation`, and `DefenseEvasion` (from T1078.004's Stealth stage). T1059 is listed under `Execution`, and T1078 under the other four.

**Complete block.** Every key this spec defines, each set once: every `alert` key, both `schedule` keys, all seventeen entity kinds with every field, all sixteen actions with every target field, `scope`, `incident`, `exclusions`, and the [shared keys](index.md#shared-platform-block). Beta-only keys are marked in comments. It shows the shape, not a rule to deploy: a real rule's query returns only the columns its mappings name, and the rule picks only the actions it needs (it would not allow and block the same file).

```yaml
configurations:
  microsoft_defender:
    enabled: true
    name: Encoded PowerShell with follow-on activity
    schema: platform::microsoft_defender::1.0
    status: PRODUCTION
    tenants: [contoso, fabrikam]
    flags: [tier0]
    contributors: [Detection Engineering]
    # Illustrative: this block sets every key so each one is shown once. A real rule's query
    # returns exactly the columns its mappings and actions name, and picks only the actions it needs.
    query: |
      DeviceProcessEvents
      | where FileName =~ "powershell.exe" and ProcessCommandLine has "-enc"
      | join kind=leftouter (DeviceNetworkEvents | project DeviceId, RemoteIP, RemoteIPType, RemoteUrl, LocalIP) on DeviceId
      | project Timestamp, ReportId, DeviceId, DeviceName, DeviceDnsDomain, DeviceNetBiosName, DeviceNtDomain,
          AccountObjectId, AccountSid, AccountUpn, AccountUpnSuffix, AccountName, AccountDomain, AccountDnsDomain,
          FileName, SHA1, SHA256, InitiatingProcessSHA1, InitiatingProcessSHA256, ProcessCommandLine,
          RemoteIP, RemoteIPType, RemoteUrl, DnsQuery, LocalIP, DnsServerIP, RegistryKey, RegistryValueName,
          NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, MailClusterQuery, MailClusterSource,
          ApplicationId, Application, OAuthApplicationId, GroupObjectId, GroupSid, GroupDistinguishedName,
          AzureResourceId, AmazonResourceName, GcpFullResourceName
    schedule:
      frequency: 1H
      lookback: 4H  # beta-only
    alert:
      title: Encoded PowerShell with follow-on activity
      description: An encoded PowerShell command ran and was followed by network, mail, and identity activity.
      severity: High
      recommendation: Review the decoded command line, isolate the device, and reset the account's credentials.
      techniques: [T1059.001, T1078.004]
      custom_details:
        CommandLine: ProcessCommandLine
        RemoteAddress: RemoteIP
      grouping: single_alert  # beta-only
    entities:
      hosts:
        - device_id: DeviceId
          name: DeviceName
          dns_domain: DeviceDnsDomain
        - netbios_name: DeviceNetBiosName
          nt_domain: DeviceNtDomain
      accounts:
        - aad_user_id: AccountObjectId
          sid: AccountSid
          upn: AccountUpn
          upn_suffix: AccountUpnSuffix
        - name: AccountName
          nt_domain: AccountDomain
          dns_domain: AccountDnsDomain
      mailboxes:
        - primary_address: RecipientEmailAddress
      files:
        - name: FileName
          sha1: SHA1
          sha256: SHA256
      processes:
        - sha1: InitiatingProcessSHA1
          sha256: InitiatingProcessSHA256
      ips:
        - address: RemoteIP
          scope: RemoteIPType
      urls:
        - address: RemoteUrl
      dns:
        - domain_name: DnsQuery
          host_ip_address: LocalIP
          server_ip: DnsServerIP
      registry_values:
        - key: RegistryKey
          value_name: RegistryValueName
      mail_messages:
        - network_message_id: NetworkMessageId
          recipient: RecipientEmailAddress
          sender: SenderFromAddress
          subject: Subject
      mail_clusters:
        - query: MailClusterQuery
          source: MailClusterSource
      cloud_applications:
        - app_id: ApplicationId
          name: Application
      oauth_applications:
        - oauth_app_id: OAuthApplicationId
      security_groups:
        - object_id: GroupObjectId
          sid: GroupSid
          distinguished_name: GroupDistinguishedName
      azure_resources:
        - resource_id: AzureResourceId
      amazon_resources:
        - amazon_resource_id: AmazonResourceName
      google_cloud_resources:
        - full_resource_name: GcpFullResourceName
    actions:
      isolate_devices:
        - device_id: DeviceId
          isolation_type: selective
      collect_investigation_packages:
        - device_id: DeviceId
      run_antivirus_scans:
        - device_id: DeviceId
      initiate_investigations:
        - device_id: DeviceId
      restrict_app_executions:
        - device_id: DeviceId
      allow_files:
        - sha1: SHA1
          sha256: SHA256
          device_groups: [Developer workstations]
      block_files:
        - sha1: SHA1
          sha256: SHA256
          device_groups: [Tier 0, Servers]
      stop_and_quarantine_files:
        - device_id: DeviceId
          sha1: SHA1
      disable_users:
        - account_sid: AccountSid
      force_user_password_resets:
        - account_sid: AccountSid
      mark_users_as_compromised:
        - account_object_id: AccountObjectId
      soft_delete_emails:
        - network_message_id: NetworkMessageId
          recipient: RecipientEmailAddress
      hard_delete_emails:
        - network_message_id: NetworkMessageId
          recipient: RecipientEmailAddress
      move_emails_to_deleted_items:
        - network_message_id: NetworkMessageId
          recipient: RecipientEmailAddress
      move_emails_to_inbox:
        - network_message_id: NetworkMessageId
          recipient: RecipientEmailAddress
      move_emails_to_junk:
        - network_message_id: NetworkMessageId
          recipient: RecipientEmailAddress
    scope:
      device_groups: [Tier 0, Servers]
    incident:  # beta-only
      exclude_from_correlation: true
    exclusions:
      - name: build-agent
        reason: The build agent runs encoded PowerShell on purpose.
        owner: detection-engineering
        expires: 2027-06-30
        ticket: SOC-2417
        enabled: true
        tenants: [fabrikam]
        raw: '| where DeviceName != BuildAgent'
        let:
          BuildAgent: build-agent-01
```

When this block is deployed to tenant `contoso`, the exclusion (scoped to `fabrikam`) is skipped and the query is sent unchanged. Its create body is [rule-microsoft-defender-complete.create.api.json](../../fixtures/platforms/microsoft-defender/rule-microsoft-defender-complete.create.api.json), shown in full, with the `PATCH` and `POST` requests, in [RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md#62-update-and-create-for-the-complete-block).

Fixtures:

- [fixtures/platforms/microsoft-defender.yaml](../../fixtures/platforms/microsoft-defender.yaml): the first example, plus a `processes` mapping and a `block_files` action.
- [fixtures/platforms/microsoft-defender-complete.yaml](../../fixtures/platforms/microsoft-defender-complete.yaml): the complete block. A test fails when a key of the field tables is missing from it.
- [fixtures/platforms/microsoft-defender-minimal.yaml](../../fixtures/platforms/microsoft-defender-minimal.yaml): the minimal block above, which sets neither `alert.grouping` nor `incident`.
- [fixtures/platforms/microsoft-defender/](../../fixtures/platforms/microsoft-defender/): the create, update, and disable bodies, the complete block's create body, the minimal block's update body (with `eventGroupingKind` and `incidentConfiguration` sent as Graph's defaults), and the beta property snapshot.
- Invalid: [rule-microsoft-defender-lookback-nrt.yaml](../../fixtures/invalid/rule-microsoft-defender-lookback-nrt.yaml) (`microsoft_defender_lookback`), [rule-microsoft-defender-entity-field.yaml](../../fixtures/invalid/rule-microsoft-defender-entity-field.yaml) (`microsoft_defender_entity_mapping`), [rule-microsoft-defender-action-target.yaml](../../fixtures/invalid/rule-microsoft-defender-action-target.yaml) (`microsoft_defender_action_target`), [rule-microsoft-defender-unknown-key.yaml](../../fixtures/invalid/rule-microsoft-defender-unknown-key.yaml) (`unknown_field`), [rule-microsoft-defender-entity-identifiers.yaml](../../fixtures/invalid/rule-microsoft-defender-entity-identifiers.yaml) (`microsoft_defender_entity_identifier`), [rule-microsoft-defender-custom-details-limit.yaml](../../fixtures/invalid/rule-microsoft-defender-custom-details-limit.yaml) (`microsoft_defender_custom_details_limit`), [rule-microsoft-defender-placeholder-limit.yaml](../../fixtures/invalid/rule-microsoft-defender-placeholder-limit.yaml) (`microsoft_defender_placeholder_limit`), [rule-microsoft-defender-lookback-max.yaml](../../fixtures/invalid/rule-microsoft-defender-lookback-max.yaml) (`microsoft_defender_lookback`).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.6 | 2026-12-11 | The limits Graph enforces when a rule is enabled, from write probes of benign disabled rules on a production tenant ([opentide#3500](https://github.com/opentidehq/opentide/issues/3500)). `microsoft_defender_entity_identifier` now means a mapping sets more than four fields (Graph: "must be mapped with between 1 and 4 identifiers", observed for 5, 6 and 7), and the rule that a `registry_values` mapping sets `key` is dropped: `valueNameColumn` alone was created and enabled, unlike [opentide#1884](https://github.com/opentidehq/opentide/issues/1884). `microsoft_defender_custom_details_limit` (more than 20 details, or names past 4 KB) and `microsoft_defender_placeholder_limit` (more than three `{{Column}}` columns in the title or the description) move from advisories to constraints, errors. `microsoft_defender_lookback` adds an upper bound, 30 days (43,200 minutes). `microsoft_defender_xdr_schedule` is retired and never reported: Graph accepted `PT2H`, `PT6H` and `P2D` as `period: Custom`, and `PT1H` with `P7D` as sent. New invalid fixtures `rule-microsoft-defender-entity-identifiers.yaml`, `-custom-details-limit.yaml`, `-placeholder-limit.yaml` and `-lookback-max.yaml`; `rule-microsoft-defender-registry-key.yaml` is removed. The complete block and its create golden split the `hosts` and `accounts` mappings in two, because one mapping of all their fields sets more than four; every key is still set once. Other valid fixtures and goldens, and the schema id, unchanged. |
| 1.7 | 2026-12-13 | An update sends `recommendedActions: ""` when `alert.recommendation` is unset, so a recommendation removed from the block is cleared on the tenant; before, the update left it out, Graph kept it, and the stored rule comparison named it on every deploy ([opentide#3573](https://github.com/opentidehq/opentide/issues/3573), [RFC 0024](../../rfcs/0024-drift-detection.md) §11.2). A create still omits it. `rule-microsoft-defender-minimal.update.api.json` gains the member; other goldens, the fixtures and the schema id unchanged. |
| 1.5 | 2026-12-10 | A [dry run](#dry-run) with the tenant's credentials reads each rule it would write ([opentide#3437](https://github.com/opentidehq/opentide/issues/3437)): `GET {base}/{id}` only, never a write, and reports `create`, `update` or `disable` with the paths that differ (`changed`), `unchanged`, or `absent` per rule and tenant, from the [stored rule comparison](#stored-rule-comparison) deploy uses. Without credentials a dry run still makes no call. A read that fails warns `microsoft_defender_rule_unread` and leaves the rule's plan as it was. No block or request body change. Schema id unchanged. |
| 1.4 | 2026-12-10 | An update sends an explicit value for every property a key of the block can remove, as opentide does since [opentide#1891](https://github.com/opentidehq/opentide/issues/1891): `[]` for every unset entity kind and automated action, `customDetails: {}`, `organizationalScope: {"deviceGroups": []}`, and, for a query that reads a Defender XDR table, the lookback Defender applies to the frequency. A create still omits them. New subsection [Unset keys](#unset-keys); the Requirements, the `entities`, `actions`, `scope`, and `schedule` sections, and Defaults & overrides say the same. The update and disable goldens now carry these values, as opentide sends them ([#129](https://github.com/opentidehq/specifications/issues/129)). Block and schema id unchanged. |
| 1.3 | 2026-12-10 | Deploy reads before it writes ([opentide#3404](https://github.com/opentidehq/opentide/issues/3404)): `GET {base}/{id}` first; a rule the tenant already holds as the body has it is not written and is reported `unchanged`; a write names the paths that differed (`changed`), so a change made on the tenant is seen before the deploy replaces it. The [stored rule comparison](#stored-rule-comparison) ignores the members Graph writes itself and reads durations by their seconds. A `404` on the `GET` is the absent rule. New [Properties the beta docs do not list](#properties-the-beta-docs-do-not-list): `detectionRule.contentProvenance` ([opentide#3426](https://github.com/opentidehq/opentide/issues/3426)). New fixture `rule-microsoft-defender.get.api.json`. No block or request body change. Schema id unchanged. |
| 1.2 | 2026-12-01 | What opentide 1.1 learned on tenants ([opentide#1895](https://github.com/opentidehq/opentide/issues/1895)). The Defender rule id is `opentide-` and the lowercase canonical `metadata.uuid`, because Graph refuses an id that begins with a digit ([opentide#1886](https://github.com/opentidehq/opentide/issues/1886)); a rule under another id is not addressed, and a create blocked by another rule's display name or alert title fails with `microsoft_defender_rule_conflict`. New constraint `microsoft_defender_entity_identifier`: a `registry_values` mapping sets `key` (observed, [opentide#1884](https://github.com/opentidehq/opentide/issues/1884)), with every kind's evidence in [Entity identifiers](#entity-identifiers). New advisories `microsoft_defender_impacted_asset_identifier`, `microsoft_defender_custom_details_limit`, and `microsoft_defender_placeholder_limit` ([opentide#1890](https://github.com/opentidehq/opentide/issues/1890)). [Query checks](#query-checks) of the block against its query's output ([opentide#1885](https://github.com/opentidehq/opentide/issues/1885), [opentide#1890](https://github.com/opentidehq/opentide/issues/1890)). An unset `alert.grouping` or `incident` is sent as Graph's default (`alertPerEvent`, `false`), not omitted ([opentide#1891](https://github.com/opentidehq/opentide/issues/1891), [#112](https://github.com/opentidehq/specifications/issues/112)). The goldens' URL and create `id` change; a minimal fixture and its update golden, and an invalid fixture, are added. Schema id unchanged. |
| 1.1 | 2026-11-25 | Tenant setup (`tenant_id`, `client_id`, `client_secret`, `ssl`; unknown keys fail), the app registration's Graph permissions, sign-in, and the tenant check; errors and retries (`PATCH` and `POST` never resent after a transient answer); the plan, dry run, and `--json` rows; a minimal example. Written down from the deployer RFC 0021 describes; no block or request change. Schema id unchanged. |
| 1.0 | 2026-11-25 | `platform::microsoft_defender::1.0`: Microsoft Defender custom detection rules on the Microsoft Graph beta custom detection contract ([RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md)). Every writable beta property is modelled, or listed as not modelled with its reason, and checked against a snapshot of the docs. The keys: `schedule` (an ISO 8601 frequency, and a beta lookback), `alert` (tactics derived from techniques, custom details, beta event grouping), `entities` (seventeen entity kinds), `actions` (sixteen automated actions), `scope.device_groups`, and beta `incident`. `status` follows the deployment status. Constraints are those the Graph docs state, plus marked opentide shape rules. The Defender rule id is `metadata.uuid`; no deployment state. |
| 1.8 | 2026-12-13 | Drift read-back: the endpoint, the not-found signal, the answer's shape and what is ignored, tactics as a set, `autoDisabled` as a difference, and the disablement expectation ([drift](../drift.md) 1.4). Unverified: Graph's wording of a missing rule's `404`. Fixtures synthetic. Schema id unchanged. |
| 1.9 | 2026-12-21 | Pull-request staging: no lookup, the rule id `opentide-<uuid>` is the address; a pull or merge request run records it in the inflight id record, and `retire-staging` sends `DELETE {base}/{id}` for a closed change (`404` counted as deleted, a failure kept as `staging_retire_failed`), never to another id. ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)). The record is kept for a `PREVIEW`-only tenant's address always, and for a tenant that accepts `RELEASE` only for an address production does not deploy there; retire deletes a binding with no open and no merged holder whether or not the default branch holds the rule, after the ownership check and never when a shard or another record binds it. Schema id unchanged. Retire never deletes an address the fetched default-branch tip would deploy on a tenant that accepts `RELEASE`; a failed ownership check, a shard or other record binding the address, or that guard leaves the rule, removes the binding, and logs `staging_retired` as left (`staging_retire_failed` stays for a refused delete or an unreadable answer); limitation: unmerged content on a both-strategies tenant is overwritten at the rule's next production deploy. |
| 1.10 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4434](https://github.com/opentidehq/opentide/issues/4434)): a `404` to the `DELETE` counts as deleted only when its body contains the recorded id (Graph's not-found for that rule, as drift reads `missing`); any other `404` is `staging_retire_failed` with the binding kept. Deploy-side change: the `DELETION` row reads a `404` as already gone only when its body contains the rule id; any other `404` fails the rule with nothing removed (no shard binding exists; a pull or merge request run's record binding stays). |
| 1.11 | 2026-12-23 | Erratum, [the rule's not-found](#deploy) ([opentidehq/opentide#4435](https://github.com/opentidehq/opentide/issues/4435), [#4436](https://github.com/opentidehq/opentide/issues/4436)): 1.10's "a `404` whose body contains the rule id" let a route `404` that echoes the request URI or path read as deleted. A `404` is now the rule missing only when its body is JSON whose `error.message` contains the rule id and not `/<id>`, case-insensitively; an HTML or non-JSON body never is, and no `error.code` is required. The `DELETION`, retire, drift and, newly, the `DISABLEMENT` read and `PATCH` use this test: any other `404` under `DISABLEMENT` fails with the new `microsoft_defender_route_not_found` instead of skipping a rule that may still run as absent. |
| 1.12 | 2026-12-23 | **Breaking.** `exclusions[]` takes the shared entry of [exclusions](../exclusions.md) 1.0: `name` and `owner`, `tenants`, `expires`, and `match` or `raw`. The old form (`query`, `tenant`) is `exclusion_invalid` ([Upgrade](../exclusions.md#upgrade), [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
