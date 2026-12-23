---
spec: platform-harfanglab
version: "1.35"
schema_id: platform::harfanglab::1.0
status: normative
supersedes: null
---

# HarfangLab (`platform::harfanglab::1.0`)

## Summary

`configurations.harfanglab` is a HarfangLab detection rule of one kind: a Sigma behavioural rule **or** a YARA scan rule, never both. There is no query validator. A Sigma rule's HarfangLab id is the Tide rule's `metadata.uuid`. A YARA file's id is the one the tenant gives it: deploy [adopts](#yara-files) the file by the marker it writes in the YARA text and keeps the id in [deployment state](../deployment-state.md).

A YARA block is written either as a whole YARA text (`yara.signature`, a [`YaraSignature`](../languages/yara-1.0.md#yarasignature)) or in the decomposed form (`meta`, `strings`, `condition`, `imports`) that deploy assembles into one rule. Both are checked offline against the [YARA language](../languages/yara-1.0.md) under the [HarfangLab profile](#yara-profile).

A Sigma block is checked offline against the [Sigma language](../languages/sigma-1.0.md) under its `harfanglab` dialect: Sigma specification 2.1.0, HarfangLab's [16 modifiers](#modifiers), and its closed [catalogue](#sigma-catalogue) of products, categories, and fields. Departures from the catalogue are warnings, because the catalogue is known to be incomplete ([RFC 0036](../../rfcs/0036-sigma-language.md)); a modifier outside the list and a `count()` aggregation, which the tenant refuses, are errors.

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Static validation MUST NOT require `sigma` or `yara`. `maturity`, `confidence`, and `action` have defaults, so a block with only the shared fields validates.
- A block MUST NOT carry both `sigma` and `yara` (`harfanglab_rule_kind`). A Sigma detection and a YARA file for the same threat are two opentide rules.
- Deploy MUST fail unless `sigma` or `yara` is present.
- A `sigma` object MUST include `logsource.product`, `selections`, and `condition`, and at least one of `logsource.category` and `logsource.service`, for static validation. Each selection MUST include `name`, `field`, and `value` (which may be `null`). The HarfangLab loader supplies an empty `selections` list when that key is omitted, so registry load accepts a Sigma block the validator rejects.
- The Tide rule `name` of a Sigma block MUST be at most 100 characters, counted as Unicode scalar values (`harfanglab_sigma_name`). HarfangLab answers a longer Sigma rule name with an HTTP 500 page. **Unverified:** the unit HarfangLab counts in; Unicode scalar values are opentide's choice, not an observation, so a name of 100 non-ASCII characters may still be refused.
- A `yara` object MUST use exactly one form. The **signature** form sets `signature` and none of `meta`, `strings`, `condition`, `imports` (`harfanglab_yara_form`). The **decomposed** form MUST include `meta.context`, `meta.os`, and `condition`; `strings` is optional.
- A block MUST satisfy every [constraint](#constraints), reported with its code.
- `sigma`, assembled as [the document deploy sends](#the-assembled-document), MUST be checked against the [Sigma language](../languages/sigma-1.0.md) under its `harfanglab` dialect. Its errors fail static validation; its warnings do not. A diagnostic MUST be reported on the [block field it comes from](#where-a-diagnostic-is-reported).
- A selection is one AND map, or a list of AND maps (an OR of groups). Entries of `selections` with the same `name` and no `group` MUST merge into one map. Entries with the same `name` and a `group` MUST become a list of maps, one per `group`, in the order each group first appears, each map merging that group's entries. Under one `name`, entries with a `group` and entries without one MUST NOT be mixed (`harfanglab_sigma_group_mixed`). The same `field` with the same `modifiers` twice under one `name` and `group` MUST be `sigma_duplicate_key`, an error, and deploy MUST refuse to compile such a block rather than keep one of the two.
- A modifier the Sigma specification has and the [list of 22](#modifiers) lacks MUST be an error (`sigma_modifier_unsupported`): the tenant refuses the rule. A `count()` aggregation after the condition MUST be the error `sigma_aggregation`; another aggregation MUST be its warning. A `product`, `category`, or field outside the [catalogue](#sigma-catalogue) MUST be a warning, not an error.
- `yara.signature`, and the rule the decomposed form assembles, MUST be checked against the [YARA language](../languages/yara-1.0.md) under the [HarfangLab profile](#yara-profile). Its errors fail static validation; its warnings do not.
- `action` SHOULD be `Alert`, `Alert & Block`, or `Alert, Block & Quarantine`. Any other string deploys as `alert`.
- `maturity` SHOULD be `Stable`, `Testing`, or `Experimental`. Any other string deploys as `experimental`.
- `confidence` SHOULD be `Weak`, `Moderate`, or `Strong`. Any other string deploys as `moderate`.
- Legacy external-id keys are invalid. `rule_id_bundle`, `rule_id`, and `rule_id::<tenant>` fail `external_id_in_rule`. Migration removes them as `external_id_unused`; HarfangLab addresses a Sigma rule by `metadata.uuid` and a YARA file by the [id in deployment state](#yara-files).

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `maturity` | string | optional | `Experimental` | Rule maturity. Mapped to HarfangLab `hl_status`. |
| `confidence` | string | optional | `Moderate` | Analyst confidence. Mapped to `rule_confidence_override`, sent only when the block sets it. |
| `action` | string | optional | `Alert` | What the agent does on a match. Mapped to `global_state`, `block_on_agent`, and `quarantine_on_agent`. |
| `tags` | list[string] | optional | null | Sigma tags, and the YARA `tags` meta line of the decomposed form. |
| `sigma` | [HarfangLabSigma](#sigma-harfanglabsigma) | optional | null | Behavioural rule. Not with `yara`. |
| `yara` | [HarfangLabYara](#yara-harfanglabyara) | optional | null | File or memory scan rule. Not with `sigma`. |

### Action, maturity, and confidence

| `action` | `global_state` | Agent |
|----------|----------------|-------|
| `Alert` | `alert` | alert only: `block_on_agent: false`, `quarantine_on_agent: false` |
| `Alert & Block` | `block` | block: `block_on_agent: true`, `quarantine_on_agent: false` |
| `Alert, Block & Quarantine` | `quarantine` | quarantine: `block_on_agent: true`, `quarantine_on_agent: true` |
| any other | `alert` | alert only: both flags `false` |

HarfangLab blocks or quarantines only with a stable rule (`hl_status: stable`): a testing or experimental rule only alerts, whatever its `global_state`. `maturity` defaults to `Experimental`, so a blocking `action` without `maturity: Stable` is the [advisory](#advisories) `harfanglab_block_not_stable`.

Both kinds send `global_state` and the two agent flags. `DISABLEMENT` forces, for a Sigma rule and a YARA file alike, `global_state: disabled` and both flags `false`, regardless of `action`; a Sigma rule is also sent `enabled: false`. A disabled rule MUST NOT keep a block or quarantine flag on the tenant. A disabled YARA file is updated, never created: `DISABLEMENT` writes only a file the tenant already holds. Unconfirmed: that HarfangLab reads `global_state: disabled` with both flags `false` as a disabled rule that neither blocks nor quarantines comes from its documentation and the request bodies, not from a recorded tenant answer.

| `maturity` | `hl_status` |
|------------|-------------|
| `Stable` | `stable` |
| `Testing` | `testing` |
| `Experimental` | `experimental` |
| any other | `experimental` |

| `confidence` | override |
|--------------|----------|
| `Weak` | `weak` |
| `Moderate` | `moderate` |
| `Strong` | `strong` |
| any other | `moderate` |

`rule_confidence_override` is sent only when the block sets `confidence`, and `rule_level_override` only when the rule sets `response.alert_severity` (mapped as the level table below maps it). An unset field sends no override, so the tenant scores the rule by its own text: the Sigma document's `level`, a YARA file's meta. A deploy MUST NOT send the `Moderate` or medium default as an override. A field the author removes is not sent, so the override an earlier deploy set stays on an existing tenant rule; clearing it is [opentidehq/opentide#4297](https://github.com/opentidehq/opentide/issues/4297).

Sigma `level` and the YARA score come from `response.alert_severity`, not from these three fields:

| `response.alert_severity` | Sigma level | YARA score |
|---------------------------|-------------|------------|
| `Informational` | `informational` | 10 |
| `Low` | `low` | 30 |
| `Medium` | `medium` | 50 |
| `High` | `high` | 70 |
| `Critical` | `critical` | 90 |
| missing or unknown | `medium` | 50 |

### `sigma` (HarfangLabSigma)

Deploy builds a Sigma YAML document. The title is the Tide rule `name`, the id is `metadata.uuid`, and the author is `metadata.author`.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `logsource.category` | string | yes, unless `service` is set | Sigma logsource category (`process_creation`). |
| `logsource.product` | string | yes | Sigma logsource product (`windows`). |
| `logsource.service` | string | optional | Sigma logsource service: a Windows event log channel of `product: windows` (`security`, `system`). Not empty (`harfanglab_sigma_empty`). Checked against the [services](#services) list: outside it, an error, since the tenant refuses it. |
| `selections` | list[Selection] | yes | Named selections. |
| `condition` | string | yes | Sigma condition expression (`selection`, `selection1 and selection2`). |
| `false_positives` | list[string] | optional | Sigma false-positive notes. |

`selections[]`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Selection name used by `condition`. |
| `group` | string | optional | OR group within the selection `name`. Entries of one name with different groups are separate maps of one Sigma selection, which matches when any of them matches. Not empty (`harfanglab_sigma_empty`). |
| `field` | string | yes | Event field (`Image`, `CommandLine`). |
| `value` | string \| integer \| float \| boolean \| null \| list of string, integer, float, and null | yes | Match value. A list is a Sigma value list. `null` (written `null`, `~`, or nothing) matches a field that is empty or absent. |
| `modifiers` | list[string] | optional | Sigma modifiers (`contains`, `endswith`). Empty when omitted. |

### Sigma language and dialect

A `sigma` object is Sigma ([sigma-1.0](../languages/sigma-1.0.md)), checked offline under that language's **`harfanglab` dialect**. This section answers the Sigma questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68). The [YARA questions](#yara-profile) of the same issue are answered in the YARA profile. HarfangLab's compiler runs server-side and is not public, and its Sigma documentation ships with the product, not on the web. The facts below come from three places: that documentation as [opentidehq/coretide](https://github.com/opentidehq/coretide) transcribed it (`Framework/Meta Schemas/Sub Schemas/MDR Systems Deployment/HarfangLab.yaml`, EUPL-1.2), its 6.3.25 revision and the 2,521 Sigma rules HarfangLab ships, and live deploys to a 6.3.25 tenant (both as the epic [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227) records them).

What the tenant refuses is an **error** when opentide can tell it for certain. A product, category, or field outside the catalogue is a **warning**, although the tenant refuses an unknown field or category too ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)): the catalogue below is what a 6.3.25 tenant accepts out of 898 candidate names, so a name outside the candidates may still be a good one. The two codes become errors in a later revision of this spec, which settles that ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196), [RFC 0036](../../rfcs/0036-sigma-language.md)).

| Question of #68 | Answer |
|-----------------|--------|
| The Sigma version `condition` follows | **Sigma specification 2.1.0** (2025-08-02, public domain): the [condition grammar](../languages/sigma-1.0.md#condition-grammar) with `or`, `and`, `not`, `1 of`, `all of`, `them`, and parentheses. Sigma 1 aggregation (`selection \| count() > 5`, `near`) was removed in 2.0. The tenant refuses `count()`, so it is the error `sigma_aggregation`; whether HarfangLab accepts the other aggregations is not published, so they are its warning. |
| The modifiers, and whether the list is closed | The [16 modifiers](#modifiers) below: 15 of the 21 HarfangLab documents, which a 6.3.25 tenant accepts, and its own `version`. The list is closed: a modifier the Sigma specification has and the list lacks is the error `sigma_modifier_unsupported`, since the tenant refuses the rule; a word in neither is the error `sigma_unknown_modifier`. |
| The `logsource` pairs and the fields per category | Not free. A `product` (`windows`, `linux`, `macos`) is required, with a `category`, a [`service`](#services), or both; a category belongs to a product, and each (product, category) pair has its own fields: 93 pairs, 11,127 field entries, and 16 [field families](#field-families), the [`eventlog` family](#the-eventlog-family) among them, in the [catalogue](#sigma-catalogue). A value outside it is a warning (`sigma_unknown_logsource`, `sigma_unknown_field`), except what the tenant refuses: a [service](#services) outside the list, a field a service does not have, and an [event log member](#event-data-fields) outside a service and `eventlog`, which are errors. |
| Whether a selection is one AND map | **A map, or a list of maps.** A map's fields must all match. A list of maps (an OR of groups) is written with `group` on the entries of one `name`: 755 of the 2,521 Sigma rules HarfangLab ships use one ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md)). There are no keyword selections. |

#### The assembled document

Deploy builds one Sigma document from the block, and the language server checks that document, not the block's keys:

| Document key | From |
|--------------|------|
| `title`, `id`, `author` | The rule's `name`, `metadata.uuid`, and `metadata.author` |
| `description` | The rule's `description`, when set |
| `references` | The values of the rule's `references.public`, in order, when there are any |
| `date`, `modified` | `metadata.created` and `metadata.modified`, each when set; a datetime as its day, `YYYY-MM-DD` ([opentide#4218](https://github.com/opentidehq/opentide/issues/4218)) |
| `level` | `response.alert_severity`, as the [level table](#action-maturity-and-confidence) maps it |
| `tags`, `falsepositives` | `tags`, and `sigma.false_positives` |
| `logsource` | `sigma.logsource.product`, `sigma.logsource.category`, and `sigma.logsource.service`, each when set |
| `detection.<name>` | The selection `name`: the entries of `selections` with that name merged into one map, or, when they carry `group`, a list of maps, one per group |
| `detection.condition` | `sigma.condition` |

An entry of `selections` becomes the map entry `field|modifier|modifier: value`, with the modifiers in the order written. Entries with the same `name` and no `group` are merged, in order, into one map: that is how a selection tests several fields. Entries with the same `name` and a `group` become a list of maps, one per group in the order each group first appears, each holding its entries in order; the group names themselves are not written. A date in `value` is written as a quoted string, since Sigma compares no date ([sigma-1.0](../languages/sigma-1.0.md#search-identifiers-and-field-keys)). A `null` value is written `null`; in a list, numbers and `null` are written unquoted and strings quoted. The same field with the same modifiers twice in one name and group is `sigma_duplicate_key`, an error, and deploy refuses to compile it: the merged map would hold the key once and lose a test, and a YAML reader that keeps the last of a repeated key, as PyYAML does, would keep only that one. The same field with different modifiers is two keys. A `value` that is a list is a Sigma value list: an OR of its items, or an AND with the `all` modifier.

#### Where a diagnostic is reported

Each diagnostic of the document maps back onto the block field it comes from. A diagnostic on generated text (the title, the id, the author, the level) is reported on the rule field it comes from, or on `sigma` when none applies; none is dropped.

| Diagnostic | Reported on |
|------------|-------------|
| `sigma_parse_error` of the condition, `sigma_unknown_identifier`, `sigma_pattern_matches_none`, `sigma_aggregation`, `sigma_all_of_them` | `sigma.condition` |
| `sigma_unused_identifier` | `sigma.selections[i].name`, `i` the first entry of that name |
| `sigma_duplicate_key` | `sigma.selections[i].field`, `i` the second entry |
| `harfanglab_sigma_group_mixed` | `sigma.selections[i].group`, `i` the first entry of that name whose `group` presence differs from the name's first entry |
| `sigma_unknown_field` | `sigma.selections[i].field` |
| `sigma_unknown_modifier`, `sigma_modifier_unsupported`, `sigma_modifier_combination` for a modifier | `sigma.selections[i].modifiers[j]` |
| `sigma_modifier_combination` for a value (`exists` with a string, `lt` with a quoted number), `sigma_comparison_decimal`, `sigma_invalid_regex`, `sigma_invalid_cidr` | `sigma.selections[i].value`, and its item `value[k]` when `value` is a list |
| `sigma_unknown_logsource` | `sigma.logsource.product`, `sigma.logsource.category`, or `sigma.logsource.service` |

#### Modifiers

HarfangLab's 21 modifiers of the Sigma specification, in the order its documentation lists them:

`all`, `base64`, `base64offset`, `cased`, `cidr`, `contains`, `endswith`, `exists`, `expand`, `fieldref`, `gt`, `gte`, `lt`, `lte`, `re`, `startswith`, `utf16`, `utf16le`, `utf16be`, `wide`, `windash`.

HarfangLab 6.3 adds its own `version`, which is not the Sigma specification's: with `lt`, `lte`, `gt`, or `gte` it compares the values as version numbers (`AgentVersion|gte|version: '3.2.1'`). A comparison beside it takes a version, a quoted string of digits separated by dots, not a number ([sigma-1.0](../languages/sigma-1.0.md#value-modifiers)), and a decimal beside it is not `sigma_comparison_decimal`. Under the `standard` dialect `version` is `sigma_unknown_modifier`. A 6.3.25 tenant refuses `version` alone, as the key's only modifier, and accepts `gte|version` ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)), so `version` alone is the error `sigma_modifier_combination`. What else the tenant refuses there is not yet known, so another misuse is a warning (`sigma_modifier_combination`, [opentidehq/opentide#4303](https://github.com/opentidehq/opentide/issues/4303)): `version` with no `lt`, `lte`, `gt`, or `gte` beside another modifier, or beside a modifier other than `lt`, `lte`, `gt`, or `gte`; and beside it any value that is not a string of digits separated by dots, with the hint to quote the version: a number (YAML reads `3.10` as the float `3.1`, and a deploy would send `3.1`, so the rule would match agents 3.1 to 3.9 too), a boolean, a null, a date, or another string.

- **Unverified.** Whether the tenant takes a version with a suffix (`3.2.1-rc1`): it warns until HarfangLab's documentation says ([opentidehq/opentide#4303](https://github.com/opentidehq/opentide/issues/4303)).

A 6.3.25 tenant refuses six of the documented modifiers as unknown, with HTTP 400: `exists`, `cased`, `windash`, `wide`, `utf16`, and `expand` ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196), recorded on a test tenant on 2026-12-23). They are not in the dialect's list, so each is the error `sigma_modifier_unsupported`, and the dialect accepts the other 15 (`utf16le` and `utf16be` among them) and `version`: 16 modifiers.

The Sigma specification 2.1.0 has ten more modifiers outside the list; each is the error `sigma_modifier_unsupported` under this dialect: `neq`, the regular-expression flags `i`, `m`, and `s` (and pySigma's long names `ignorecase`, `multiline`, `dotall`), and the time modifiers `minute`, `hour`, `day`, `week`, `month`, and `year`. A tenant refusal was observed for `re|i` ([opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203)); the other nine are refused because HarfangLab's list is closed, not observed one by one, so a tenant that accepts one of them is a known risk.

The modifiers a selection takes, and what they do, are the specification's ([sigma-1.0](../languages/sigma-1.0.md#value-modifiers)); the modifier checks apply as written there, so `re` and `cidr` stay first.

### Sigma catalogue

The pairs and fields of the `harfanglab` dialect: what a HarfangLab 6.3.25 tenant's Sigma compiler accepts. A field name is matched exactly, case included (`Imphash` is a field and `imphash` is not). The tables hold the names only; the descriptions in opentide's catalogue (`data/catalogs/sigma/harfanglab.toml`) serve hover and completion and are not copied here. A category's fields are the fields its row lists plus the members of the [field families](#field-families) it names: a name valid for `file_create` is not valid for `registry_event` unless that row lists it or one of its families does.

Source: on 2026-12-23 a dry-run compile (`POST SigmaRule/` with `dry_run: true`) of rules naming 898 candidate fields plus one bogus name, for every log source; the tenant's refusal names every field it does not accept, so the rest are accepted. The lists are recorded on [opentidehq/opentide#4197](https://github.com/opentidehq/opentide/issues/4197) (fields per log source), [#4198](https://github.com/opentidehq/opentide/issues/4198) (the families), and [#4199](https://github.com/opentidehq/opentide/issues/4199) (the refused fields). Of the earlier catalogue, a transcription of HarfangLab's documentation as of opentidehq/coretide commit `dd66cb3`, the tenant refuses seven `eventlog` fields (`Computer`, `Keywords`, `Level`, `Message`, `Opcode`, `Provider`, `Task`), which are not in the catalogue; every other name it held is accepted and kept. A name outside the 898 candidates is not known either way, so it is a warning in this revision.

There are 3 products, 93 (product, category) pairs, 11,127 field entries, and 16 field families.

#### Services

The eight Windows event log services of HarfangLab's 6.3 documentation, all of `product: windows`, spelled as a HarfangLab 6.3.25 tenant accepts them (recorded on 2026-12-23, [opentide#4205](https://github.com/opentidehq/opentide/issues/4205#issuecomment-8001521533)):

`application`, `security`, `system`, `powershell`, `powershell-classic`, `defender`, `terminalservices-remoteconnectionmanager`, `terminalservices-localsessionmanager`.

- **Another service is an error,** `sigma_unknown_logsource` at the service: the tenant refuses it ("Does not match any known logsource"). `windefend`, the Sigma taxonomy's spelling for Defender, is one; `defender` is HarfangLab's.
- **Two services are a warning:** `auditd` (on `linux`) and a `sysmon` with no product. The tenant's API lists them; HarfangLab's documentation does not, and whether a rule on them deploys is unverified.
- **A listed service under another product than `windows`** is a warning: whether the tenant takes it there is unverified.
- **A service needs no `category`;** the tenant accepts a service with one or without one. A `product` with neither is refused (the block's schema refuses it, and the dialect warns).
- **Fields.** With a listed `service` and no `category`, the rule's fields are the [`eventlog` family](#the-eventlog-family), the families `windows/eventlog` names ([field families](#field-families)), and the [event log members](#event-data-fields). The tenant refuses any other field, so it is the error `sigma_unknown_field`. With a `category` too, the category's fields apply, and a field outside them is the usual warning.

#### The eventlog family

The fields of a Windows event log record: what a HarfangLab 6.3.25 tenant's compiler accepts for the eight [services](#services) and for `eventlog`, which take the same fields (recorded on 2026-12-23, [opentide#4197](https://github.com/opentidehq/opentide/issues/4197#issuecomment-8002834391): 86 names, the shared families aside), and `EventID`, a field of `eventlog` the tenant accepts ([opentide#4199](https://github.com/opentidehq/opentide/issues/4199#issuecomment-8002836897)). The tenant refuses seven names the catalogue used to list on `eventlog`: `Computer`, `Keywords`, `Level`, `Message`, `Opcode`, `Provider`, `Task`; they are not members. The recording tried 898 candidate names, so a field outside them could still exist. The 87 members:

`Accesses`, `AccessMask`, `AccountExpires`, `AccountName`, `AllowedToDelegateTo`, `AttributeLDAPDisplayName`, `AuditPolicyChanges`, `AuthenticationPackageName`, `CallingProcessName`, `Channel`, `ComputerAccountChange`, `ComputerName`, `DestinationAddress`, `DestinationPort`, `DisplayName`, `DnsHostName`, `event_data`, `EventDataBinary`, `EventDataParam1`, `EventDataParam2`, `EventID`, `FailureCode`, `GroupName`, `GroupSid`, `HiveName`, `HomeDirectory`, `HomePath`, `ImpersonationLevel`, `IpAddress`, `LDAPDisplayName`, `LogName`, `LogonHours`, `LogonProcessName`, `LogonType`, `MemberSid`, `NewTargetUserName`, `NewUacValue`, `ObjectClass`, `ObjectName`, `ObjectType`, `ObjectValueName`, `OldTargetUserName`, `OldUacValue`, `OperationType`, `PasswordLastSet`, `Path`, `PrimaryGroupId`, `PrivilegeList`, `ProfilePath`, `Properties`, `RelativeTargetName`, `SamAccountName`, `ScriptPath`, `ServiceFileName`, `ServiceName`, `ServicePrincipalNames`, `ShareName`, `SidHistory`, `Source`, `SourceAddress`, `SourceNetworkAddress`, `SourcePort`, `Status`, `SubjectDomainName`, `SubjectLogonId`, `SubjectUserName`, `SubjectUserSid`, `TargetDomainName`, `TargetOutboundUserName`, `TargetSid`, `TargetUserName`, `TargetUserSid`, `TaskName`, `TicketEncryptionType`, `TicketOptions`, `updatelist`, `updateRevisionNumber`, `updateTitle`, `user_data`, `UserAccountControl`, `UserName`, `UserParameters`, `UserPrincipalName`, `UserWorkstations`, `Value`, `Workstation`, `WorkstationName`.

A service with no `category` has this family, and so does the category `eventlog` ([opentide#4197](https://github.com/opentidehq/opentide/issues/4197)).

#### Event data fields

A field that starts with `event_data.` or `user_data.` (`event_data.TargetUserName`) is a Windows event log member. It is a field of a rule with a `service` (with or without a category) and of the category `eventlog`, which takes the same fields as the services, and it is never `sigma_unknown_field` there. Anywhere else the tenant refuses it (recorded on `linux` and on the windows category `process_creation`), so it is the error `sigma_unknown_field`. Only the prefix with its dot counts: `event_dataTargetUserName` is an ordinary field.

#### Field families

A field family is a list of fields that several categories share; the rows below name the families of each category. Its members are listed: no prefix stands for them, so a name that starts like a member (`ProcessMadeUp`, `SessionId`) is not a field. `agent` is on every category, `session` on every Windows one, and a process family on every category of its product but eight Windows ones (`driver_load`, `group`, `ldap_request`, `login_event`, `logout_event`, `msi_installation`, `user`, `wmi_event`), which take the process's logon type alone (`ProcessSessionLogonType`, a member of `session`).

| Family | Categories | Members |
|--------|------------|---------|
| `agent` | every category | `AgentAdditionalInfo1`, `AgentAdditionalInfo2`, `AgentAdditionalInfo3`, `AgentAdditionalInfo4`, `AgentDistroid`, `AgentDnsDomainName`, `AgentDomain`, `AgentDomainName`, `AgentHostname`, `AgentId`, `AgentIpAddress`, `AgentOsProductType`, `AgentOsType`, `AgentOsVersion`, `AgentVersion` |
| `session` | every `windows` category | `SessionLogonType`, `ProcessSessionLogonType` |
| `process_windows` | every `windows` category but the eight above | `ProcessAncestors`, `ProcessCommandLine`, `ProcessCompany`, `ProcessCurrentDirectory`, `ProcessDescription`, `ProcessFakeParentImage`, `ProcessFileVersion`, `ProcessGrandparentCommandLine`, `ProcessGrandparentCompany`, `ProcessGrandparentDescription`, `ProcessGrandparentGrandparentCommandLine`, `ProcessGrandparentImage`, `ProcessGrandparentImageDriveType`, `ProcessGrandparentIntegrityLevel`, `ProcessGrandparentInternalName`, `ProcessGrandparentMinimalStackTrace`, `ProcessGrandparentName`, `ProcessGrandparentOriginalFileName`, `ProcessGrandparentParentCommandLine`, `ProcessGrandparentParentImage`, `ProcessGrandparentProcessName`, `ProcessGrandparentProduct`, `ProcessGrandparentSignature`, `ProcessGrandparentSigned`, `ProcessGrandparentUserSID`, `ProcessGuid`, `ProcessId`, `ProcessImage`, `ProcessImageDriveType`, `ProcessImphash`, `ProcessIntegrityLevel`, `ProcessInternalName`, `ProcessInvalidSignatureDetails`, `ProcessIsFileObjectTransacted`, `ProcessLegalCopyright`, `ProcessLogonId`, `ProcessMd5`, `ProcessMinimalStackTrace`, `ProcessName`, `ProcessOriginalFileName`, `ProcessPETimestamp`, `ProcessPETimestampStr`, `ProcessParentCommandLine`, `ProcessParentCompany`, `ProcessParentDescription`, `ProcessParentGrandparentCommandLine`, `ProcessParentImage`, `ProcessParentImageDriveType`, `ProcessParentIntegrityLevel`, `ProcessParentInternalName`, `ProcessParentName`, `ProcessParentOriginalFileName`, `ProcessParentProcessName`, `ProcessParentProduct`, `ProcessParentSignature`, `ProcessParentSigned`, `ProcessParentUser`, `ProcessParentUserSID`, `ProcessProcessName`, `ProcessProduct`, `ProcessProductVersion`, `ProcessProtection`, `ProcessServiceName`, `ProcessServicePath`, `ProcessServiceStartType`, `ProcessSession`, `ProcessSessionLogonType`, `ProcessSha1`, `ProcessSha256`, `ProcessSignature`, `ProcessSignatureDetails`, `ProcessSignatureRootDisplayName`, `ProcessSignatureRootIssuerName`, `ProcessSignatureRootSerialNumber`, `ProcessSignatureRootThumbprint`, `ProcessSignatureSignerDisplayName`, `ProcessSignatureSignerIssuerName`, `ProcessSignatureSignerSerialNumber`, `ProcessSignatureSignerThumbprint`, `ProcessSignatureStatus`, `ProcessSigned`, `ProcessSize`, `ProcessStackTrace`, `ProcessUser`, `ProcessUserSID` |
| `process_linux` | every `linux` category | `ProcessAncestors`, `ProcessCommandLine`, `ProcessCurrentDirectory`, `ProcessEffectiveGroup`, `ProcessEffectiveUsername`, `ProcessGrandparentCommandLine`, `ProcessGrandparentGrandparentCommandLine`, `ProcessGrandparentImage`, `ProcessGrandparentName`, `ProcessGrandparentParentCommandLine`, `ProcessGrandparentParentImage`, `ProcessGrandparentProcessName`, `ProcessGroup`, `ProcessGuid`, `ProcessId`, `ProcessImage`, `ProcessIsKernelProcess`, `ProcessMd5`, `ProcessMemfdName`, `ProcessName`, `ProcessParentCommandLine`, `ProcessParentGrandparentCommandLine`, `ProcessParentImage`, `ProcessParentIsKernelProcess`, `ProcessParentName`, `ProcessParentProcessName`, `ProcessParentUser`, `ProcessProcessName`, `ProcessRealGroup`, `ProcessRealUsername`, `ProcessSavedGroup`, `ProcessSavedUsername`, `ProcessSha1`, `ProcessSha256`, `ProcessSize`, `ProcessUser` |
| `process_macos` | every `macos` category | `ProcessAncestors`, `ProcessCdHash`, `ProcessCodesigningFlags`, `ProcessCodesigningFlagsStr`, `ProcessCommandLine`, `ProcessCurrentDirectory`, `ProcessEffectiveGroup`, `ProcessEffectiveUsername`, `ProcessGrandparentCommandLine`, `ProcessGrandparentGrandparentCommandLine`, `ProcessGrandparentImage`, `ProcessGrandparentName`, `ProcessGrandparentParentCommandLine`, `ProcessGrandparentParentImage`, `ProcessGrandparentProcessName`, `ProcessGrandparentSignatureSigningId`, `ProcessGrandparentSigned`, `ProcessGuid`, `ProcessId`, `ProcessImage`, `ProcessIsPlatformBinary`, `ProcessMd5`, `ProcessName`, `ProcessParentCodesigningFlagsStr`, `ProcessParentCommandLine`, `ProcessParentGrandparentCommandLine`, `ProcessParentImage`, `ProcessParentName`, `ProcessParentProcessName`, `ProcessParentSigned`, `ProcessParentUser`, `ProcessProcessName`, `ProcessRealGroup`, `ProcessRealUsername`, `ProcessSha1`, `ProcessSha256`, `ProcessSignatureSigningId`, `ProcessSignatureTeamId`, `ProcessSigned`, `ProcessSize`, `ProcessUser` |
| `account_linux` | `linux/logout_event`, `linux/auth_event` | `Kind`, `SourceHost`, `SourceUsername`, `TargetGid`, `TargetGroup`, `TargetUid`, `TargetUsername`, `Tty` |
| `etwti_memory_copy` | `windows/etwti_ntreadvirtualmemory`, `windows/etwti_ntwritevirtualmemory` | `BaseAddress`, `BaseAddressFunction`, `BaseAddressModule`, `Image`, `IsRemote`, `Length`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessId`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID`, `ThreadId` |
| `etwti_process_state` | `windows/etwti_ntresumeprocess`, `windows/etwti_ntsuspendprocess` | `Image`, `IsRemote`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessId`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID`, `ThreadId` |
| `etwti_thread_state` | `windows/etwti_ntresumethread`, `windows/etwti_ntsuspendthread` | `Image`, `IsRemote`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessId`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID`, `TargetThreadId`, `ThreadId` |
| `file_macos` | `macos/filesystem_event`, `macos/file_create`, `macos/file_event`, `macos/filesystem_create` | `FileMd5`, `FileSha1`, `FileSha256`, `FileSize`, `FileType`, `Gid`, `Image`, `Kind`, `Mode`, `OldMode`, `Path`, `Permissions`, `PrettyMode`, `PrettyOldMode`, `TargetPath`, `Uid` |
| `file_windows` | `windows/file_create`, `windows/file_read`, `windows/file_write`, `windows/file_rename`, `windows/file_remove`, `windows/file_shadowcopy`, `windows/file_download`, `windows/file_written_executable`, `windows/file_written_pdf`, `windows/filesystem_event`, `windows/filesystem_create`, `windows/filesystem_download`, `windows/filesystem_read`, `windows/filesystem_remove`, `windows/filesystem_rename`, `windows/filesystem_shadowcopy`, `windows/filesystem_write`, `windows/filesystem_written_antivirus`, `windows/filesystem_written_executable`, `windows/filesystem_written_pdf`, `windows/file_event` | `AppZoneId`, `CreateDisposition`, `CreateDispositionStr`, `CreateOptions`, `CreateOptionsStr`, `FileAuthentihashSha1`, `FileAuthentihashSha256`, `FileCompany`, `FileDescription`, `FileDriveType`, `FileImphash`, `FileInternalName`, `FileInvalidSignatureDetails`, `FileLegalCopyright`, `FileMd5`, `FileName`, `FileOriginalFileName`, `FilePETimestamp`, `FilePETimestampStr`, `FileProduct`, `FileProductVersion`, `FileSha1`, `FileSha256`, `FileSignature`, `FileSignatureDetails`, `FileSignatureRootDisplayName`, `FileSignatureRootIssuerName`, `FileSignatureRootSerialNumber`, `FileSignatureRootThumbprint`, `FileSignatureRootThumbprintSha256`, `FileSignatureSignerDisplayName`, `FileSignatureSignerIssuerName`, `FileSignatureSignerSerialNumber`, `FileSignatureSignerThumbprint`, `FileSignatureSignerThumbprintSha256`, `FileSignatureStatus`, `FileSigned`, `FileSize`, `FileType`, `FileVersion`, `FirstBytes`, `HostIpAddress`, `HostUrl`, `Image`, `Kind`, `LastWriterPackageFamilyName`, `MinimalStackTrace`, `Path`, `ReferrerUrl`, `SourceIpAddress`, `SourceUrl`, `SourceUrlHost`, `SourceUrlPassword`, `SourceUrlPath`, `SourceUrlPort`, `SourceUrlQueryParams`, `SourceUrlScheme`, `SourceUrlUsername`, `StackTrace`, `TargetFilename`, `TargetPath`, `UrlZone`, `ZoneId` |
| `library_unix` | `linux/library_event`, `macos/library_event` | `Hashes`, `Image`, `ImageLoaded`, `ImageSize`, `md5`, `sha1`, `sha256` |
| `network_unix` | `linux/network_connection`, `macos/network_connection` | `DestinationHostname`, `DestinationIp`, `DestinationIsIpv6`, `DestinationNames`, `DestinationPort`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourceIp`, `SourceIsIpv6`, `SourcePort`, `User` |
| `network_windows` | `windows/network_connection`, `windows/network_dpi`, `windows/network_close`, `windows/network_event` | `ConnectionGuid`, `ConnectionSuccessful`, `DestinationHostname`, `DestinationIp`, `DestinationIsIpv6`, `DestinationNames`, `DestinationPort`, `Image`, `IncomingApplicationProtocol`, `IncomingBytesCount`, `IncomingHttpResponseCode`, `IncomingHttpResponseContentLength`, `IncomingHttpResponseContentType`, `IncomingHttpResponseLastModified`, `IncomingHttpResponseServer`, `IncomingHttpResponseVersion`, `IncomingSshBannerComments`, `IncomingSshProtoVersion`, `IncomingSshServerFingerprint`, `IncomingSshServerPubkeyAndCertAlgo`, `IncomingSshSoftwareVersion`, `IncomingTlsAlpn`, `IncomingTlsCertificateDisplayName`, `IncomingTlsCertificateIssuerName`, `IncomingTlsCertificateThumbprintSha1`, `IncomingTlsCertificateThumbprintSha256`, `IncomingTlsJa3s`, `IncomingTlsVersion`, `Initiated`, `OutgoingApplicationProtocol`, `OutgoingBytesCount`, `OutgoingHttpRequestContentLength`, `OutgoingHttpRequestContentType`, `OutgoingHttpRequestCookies`, `OutgoingHttpRequestHost`, `OutgoingHttpRequestMethod`, `OutgoingHttpRequestPath`, `OutgoingHttpRequestReferer`, `OutgoingHttpRequestUserAgent`, `OutgoingHttpRequestVersion`, `OutgoingSshBannerComments`, `OutgoingSshProtoVersion`, `OutgoingSshSoftwareVersion`, `OutgoingTlsAlpn`, `OutgoingTlsJa3`, `OutgoingTlsJa3n`, `OutgoingTlsJa4`, `OutgoingTlsSni`, `OutgoingTlsVersion`, `Protocol`, `ProtocolNumber`, `SourceIp`, `SourceIsIpv6`, `SourcePort`, `User` |
| `powershell` | `windows/powershell_event`, `windows/ps_script` | `Image`, `InvalidSignatureDetails`, `Md5`, `Path`, `PowershellCommand`, `PowershellScriptPath`, `ScriptBlockText`, `ScriptNumberOfLines`, `ScriptSignatureRootDisplayName`, `ScriptSignatureRootIssuerName`, `ScriptSignatureRootSerialNumber`, `ScriptSignatureRootThumbprint`, `ScriptSignatureRootThumbprintSha256`, `ScriptSignatureSignerDisplayName`, `ScriptSignatureSignerIssuerName`, `ScriptSignatureSignerSerialNumber`, `ScriptSignatureSignerThumbprint`, `ScriptSignatureSignerThumbprintSha256`, `ScriptSize`, `Sha1`, `Sha256`, `Signature`, `SignatureDetails`, `SignatureStatus`, `Signed` |
| `eventlog` | `windows/eventlog`, and a [service](#services) with no category | the 87 of [the eventlog family](#the-eventlog-family) |

#### Windows (`product: windows`)

70 categories. A category marked *undocumented* is not in HarfangLab's documentation; its stock rules or its API's list of log sources (`GET SigmaRule/logsources/`) name it ([opentidehq/opentide#4200](https://github.com/opentidehq/opentide/issues/4200)).

| Category | Fields | Families |
|----------|--------|----------|
| `process_creation` | `CommandLine`, `Company`, `CurrentDirectory`, `Description`, `GrandparentImage`, `GrandparentIntegrityLevel`, `GrandparentCommandLine`, `Image`, `ImageDriveType`, `Imphash`, `IntegrityLevel`, `InternalName`, `FileVersion`, `LegalCopyright`, `LogonId`, `md5`, `OriginalFileName`, `ParentImage`, `ParentCommandLine`, `ParentIntegrityLevel`, `Product`, `ProductVersion`, `sha1`, `sha256`, `User`, `UserSID`, `Signed`, `Signature`, `SignatureStatus`, `Ancestors`, `StackTrace`, `MinimalStackTrace`, `LnkLinked`, `LnkPath`, `LnkDriveType`, `IsFileObjectTransacted`, `AuthentihashSha1`, `AuthentihashSha256`, `Hashes`, `InvalidSignatureDetails`, `Name`, `NewProcessName`, `Path`, `Protection`, `ServiceName`, `ServicePath`, `ServiceStartType`, `SignatureDetails`, `Subsystem`, `TerminalSessionId`, `Username`, `Wsl1DistributionFlavor`, `Wsl1DistributionName`, `Wsl1DistributionUid`, `Wsl1DistributionVersion` | `agent`, `session`, `process_windows` |
| `network_connection` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User`, `ConnectionGuid` | `agent`, `session`, `process_windows`, `network_windows` |
| `network_dpi` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User`, `ConnectionGuid`, `IncomingApplicationProtocol`, `OutgoingApplicationProtocol`, `OutgoingTlsVersion`, `OutgoingTlsSni`, `OutgoingTlsAlpn`, `OutgoingTlsJa3`, `OutgoingTlsJa3n`, `OutgoingTlsJa4`, `IncomingTlsVersion`, `IncomingTlsAlpn`, `IncomingTlsJa3s`, `IncomingTlsCertificateThumbprintSha1`, `IncomingTlsCertificateThumbprintSha256`, `IncomingTlsCertificateDisplayName`, `IncomingTlsCertificateIssuerName`, `OutgoingHttpRequestVersion`, `OutgoingHttpRequestContentType`, `OutgoingHttpRequestContentLength`, `OutgoingHttpRequestMethod`, `OutgoingHttpRequestPath`, `OutgoingHttpRequestUserAgent`, `OutgoingHttpRequestHost`, `OutgoingHttpRequestReferer`, `OutgoingHttpRequestCookies`, `IncomingHttpResponseVersion`, `IncomingHttpResponseContentType`, `IncomingHttpResponseContentLength`, `IncomingHttpResponseCode`, `IncomingHttpResponseLastModified`, `IncomingHttpResponseServer`, `OutgoingSshProtoVersion`, `OutgoingSshSoftwareVersion`, `OutgoingSshBannerComments`, `IncomingSshProtoVersion`, `IncomingSshSoftwareVersion`, `IncomingSshBannerComments`, `IncomingSshServerPubkeyAndCertAlgo`, `IncomingSshServerFingerprint` | `agent`, `session`, `process_windows`, `network_windows` |
| `network_close` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User`, `ConnectionGuid`, `ConnectionSuccessful`, `IncomingBytesCount`, `OutgoingBytesCount`, `IncomingApplicationProtocol`, `OutgoingApplicationProtocol` | `agent`, `session`, `process_windows`, `network_windows` |
| `driver_load` | `ImageLoaded`, `Signed`, `Signature`, `SignatureStatus`, `DriverMd5`, `DriverSha1`, `DriverSha256`, `Company`, `Description`, `FileVersion`, `InternalName`, `LegalCopyright`, `OriginalFileName`, `Product`, `ProductVersion`, `AuthentihashSha1`, `AuthentihashSha256`, `DriverPETimestamp`, `DriverPETimestampStr`, `DriverSignatureRootDisplayName`, `DriverSignatureRootIssuerName`, `DriverSignatureRootSerialNumber`, `DriverSignatureRootThumbprint`, `DriverSignatureRootThumbprintSha256`, `DriverSignatureSignerDisplayName`, `DriverSignatureSignerIssuerName`, `DriverSignatureSignerSerialNumber`, `DriverSignatureSignerThumbprint`, `DriverSignatureSignerThumbprintSha256`, `Hashes`, `Imphash`, `InvalidSignatureDetails`, `SignatureDetails`, `md5`, `sha1`, `sha256` | `agent`, `session` |
| `library_event` | `Company`, `Description`, `FileVersion`, `InternalName`, `Image`, `ImageLoaded`, `ImageLoadedDriveType`, `LegalCopyright`, `OriginalFileName`, `Product`, `ProductVersion`, `Signed`, `Signature`, `SignatureStatus`, `StackTrace`, `MinimalStackTrace`, `AppDomainID`, `AssemblyFlags`, `AssemblyFlagsStr`, `FullyQualifiedAssemblyName`, `AssemblyName`, `AssemblyVersion`, `AssemblyCulture`, `AssemblyToken`, `ModuleFlags`, `ModuleFlagsStr`, `ModuleILPath`, `ModuleNativePath`, `ManagedPdbBuildPath`, `NativePdbBuildPath`, `LibraryType`, `AuthentihashSha1`, `AuthentihashSha256`, `Hashes`, `ImageSignatureRootDisplayName`, `ImageSignatureRootIssuerName`, `ImageSignatureRootSerialNumber`, `ImageSignatureRootThumbprint`, `ImageSignatureRootThumbprintSha256`, `ImageSignatureSignerDisplayName`, `ImageSignatureSignerIssuerName`, `ImageSignatureSignerSerialNumber`, `ImageSignatureSignerThumbprint`, `ImageSignatureSignerThumbprintSha256`, `ImageSize`, `Imphash`, `InvalidSignatureDetails`, `SignatureDetails`, `md5`, `sha1`, `sha256` | `agent`, `session`, `process_windows` |
| `remote_thread` | `NewThreadId`, `SourceProcessId`, `SourceImage`, `StartAddress`, `StartModule`, `StartFunction`, `TargetProcessId`, `StackTrace`, `MinimalStackTrace`, `SourceProcessCommandLine`, `SourceProcessCompany`, `SourceProcessCurrentDirectory`, `SourceProcessDescription`, `SourceProcessFileVersion`, `SourceProcessGrandparentCommandLine`, `SourceProcessGrandparentImage`, `SourceProcessGrandparentIntegrityLevel`, `SourceProcessGuid`, `SourceProcessImage`, `SourceProcessImphash`, `SourceProcessIntegrityLevel`, `SourceProcessInternalName`, `SourceProcessInvalidSignatureDetails`, `SourceProcessLegalCopyright`, `SourceProcessLogonId`, `SourceProcessMd5`, `SourceProcessName`, `SourceProcessOriginalFileName`, `SourceProcessPETimestamp`, `SourceProcessParentCommandLine`, `SourceProcessParentImage`, `SourceProcessParentIntegrityLevel`, `SourceProcessProduct`, `SourceProcessProductVersion`, `SourceProcessSha1`, `SourceProcessSha256`, `SourceProcessSignature`, `SourceProcessSignatureDetails`, `SourceProcessSignatureRootDisplayName`, `SourceProcessSignatureRootIssuerName`, `SourceProcessSignatureRootSerialNumber`, `SourceProcessSignatureRootThumbprint`, `SourceProcessSignatureRootThumbprintSha256`, `SourceProcessSignatureSignerDisplayName`, `SourceProcessSignatureSignerIssuerName`, `SourceProcessSignatureSignerSerialNumber`, `SourceProcessSignatureSignerThumbprint`, `SourceProcessSignatureSignerThumbprintSha256`, `SourceProcessSignatureStatus`, `SourceProcessSigned`, `SourceProcessSize`, `SourceProcessUser`, `SourceProcessUserSID`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID` | `agent`, `session`, `process_windows` |
| `injected_thread` | `TargetProcessId`, `TargetImage`, `SourceProcessId`, `SourceImage`, `NewThreadId`, `StartAddress`, `RegionBaseAddress`, `RegionSize`, `RegionStateHex`, `RegionState`, `RegionProtectionHex`, `RegionProtection`, `RegionTypeHex`, `RegionType`, `RegionAllocationBase`, `RegionAllocationProtectionHex`, `RegionAllocationProtection`, `RegionAllocationSize`, `RegionMappedFile`, `RegionDump`, `ThreadDump`, `StackTrace`, `MinimalStackTrace`, `IsRemoteThread`, `SourceProcessCommandLine`, `SourceProcessCompany`, `SourceProcessCurrentDirectory`, `SourceProcessDescription`, `SourceProcessFileVersion`, `SourceProcessGrandparentCommandLine`, `SourceProcessGrandparentImage`, `SourceProcessGrandparentIntegrityLevel`, `SourceProcessGuid`, `SourceProcessImage`, `SourceProcessImphash`, `SourceProcessIntegrityLevel`, `SourceProcessInternalName`, `SourceProcessInvalidSignatureDetails`, `SourceProcessLegalCopyright`, `SourceProcessLogonId`, `SourceProcessMd5`, `SourceProcessName`, `SourceProcessOriginalFileName`, `SourceProcessPETimestamp`, `SourceProcessParentCommandLine`, `SourceProcessParentImage`, `SourceProcessParentIntegrityLevel`, `SourceProcessProduct`, `SourceProcessProductVersion`, `SourceProcessSha1`, `SourceProcessSha256`, `SourceProcessSignature`, `SourceProcessSignatureDetails`, `SourceProcessSignatureRootDisplayName`, `SourceProcessSignatureRootIssuerName`, `SourceProcessSignatureRootSerialNumber`, `SourceProcessSignatureRootThumbprint`, `SourceProcessSignatureRootThumbprintSha256`, `SourceProcessSignatureSignerDisplayName`, `SourceProcessSignatureSignerIssuerName`, `SourceProcessSignatureSignerSerialNumber`, `SourceProcessSignatureSignerThumbprint`, `SourceProcessSignatureSignerThumbprintSha256`, `SourceProcessSignatureStatus`, `SourceProcessSigned`, `SourceProcessSize`, `SourceProcessUser`, `SourceProcessUserSID`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID` | `agent`, `session`, `process_windows` |
| `raw_device_access` | `Image`, `Device`, `DesiredAccess`, `DesiredAccessStr`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows` |
| `process_access` | `CallTrace`, `StackTrace`, `MinimalStackTrace`, `GrantedAccess`, `GrantedAccessStr`, `SourceImage`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessPETimestamp`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSize`, `TargetProcessUser`, `TargetProcessUserSID`, `TargetProcessGuid`, `TargetProcessHashes`, `TargetProcessId`, `TargetProcessInvalidSignatureDetails`, `TargetProcessMinimalStackTrace`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessStackTrace` | `agent`, `session`, `process_windows` |
| `process_duplicate_handle` | `CallerImage`, `CallerProcessId`, `SourceImage`, `SourceProcessId`, `DestinationImage`, `DestinationProcessId`, `TargetImage`, `TargetProcessId`, `GrantedAccess`, `GrantedAccessStr`, `CallTrace`, `StackTrace`, `MinimalStackTrace`, `CallerIsDestination`, `CallerProcessGuid`, `DestinationProcessGuid`, `SourceProcessGuid`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID` | `agent`, `session`, `process_windows` |
| `process_tampered` | `Image`, `Type`, `EntrypointBytesMatchEnd`, `EntrypointBytesMatchStart`, `EntrypointFile`, `EntrypointMemory`, `EntrypointModified`, `HeaderBytesMatchEnd`, `HeaderBytesMatchStart`, `HeaderFile`, `HeaderMemory`, `HeaderModified`, `ProcessID` | `agent`, `session`, `process_windows` |
| `etwti_ntallocatevirtualmemory` | `ProcessId`, `ThreadId`, `Image`, `TargetProcessId`, `TargetImage`, `BaseAddress`, `RegionSize`, `AllocationType`, `AllocationTypeStr`, `ProtectionMask`, `ProtectionMaskStr`, `IsRemote`, `IsKernelCaller`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID` | `agent`, `session`, `process_windows` |
| `registry_event` | `EventType`, `Image`, `TargetObject`, `Details`, `PreviousDetails`, `DetailsAdded`, `DetailsRemoved`, `IsPreviousDetailsSet`, `ValueType`, `NewName`, `HivePath`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows` |
| `named_pipe_creation` | `PipeName`, `NamedPipeType`, `InboundQuota`, `OutboundQuota`, `MaximumInstances`, `DesiredAccess`, `Kind`, `StackTrace`, `MinimalStackTrace`, `Image` | `agent`, `session`, `process_windows` |
| `named_pipe_connection` | `PipeName`, `Kind`, `StackTrace`, `MinimalStackTrace`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessPETimestamp`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSize`, `TargetProcessUser`, `TargetProcessUserSID`, `Image`, `TargetProcessGuid`, `TargetProcessHashes`, `TargetProcessId`, `TargetProcessInvalidSignatureDetails`, `TargetProcessMinimalStackTrace`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessStackTrace` | `agent`, `session`, `process_windows` |
| `file_create` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows`, `file_windows` |
| `file_read` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows`, `file_windows` |
| `file_write` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `FirstBytes`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows`, `file_windows` |
| `file_rename` | `Path`, `TargetPath`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows`, `file_windows` |
| `file_remove` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows`, `file_windows` |
| `file_shadowcopy` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `CreateOptions`, `CreateOptionsStr`, `CreateDisposition`, `CreateDispositionStr`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows`, `file_windows` |
| `file_download` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `Kind`, `SourceUrl`, `SourceUrlScheme`, `SourceUrlHost`, `SourceUrlPort`, `SourceUrlPath`, `SourceUrlQueryParams`, `SourceUrlUsername`, `SourceUrlPassword`, `UrlZone`, `ZoneId`, `HostUrl`, `ReferrerUrl`, `HostIpAddress`, `SourceIpAddress`, `AppZoneId`, `LastWriterPackageFamilyName`, `StackTrace`, `MinimalStackTrace` | `agent`, `session`, `process_windows`, `file_windows` |
| `powershell_event` | `PowershellCommand`, `ScriptBlockText`, `PowershellScriptPath`, `Path`, `Signed`, `Signature`, `SignatureStatus`, `Md5`, `Sha1`, `Sha256`, `ScriptSize`, `ScriptNumberOfLines` | `agent`, `session`, `process_windows`, `powershell` |
| `url_request` | `RequestUrl`, `RequestUrlVerb`, `RequestUrlScheme`, `RequestUrlHost`, `RequestUrlPort`, `RequestUrlPath`, `RequestUrlQueryParams`, `RequestUrlUsername`, `RequestUrlPassword`, `UserAgent` | `agent`, `session`, `process_windows` |
| `login_event` | `Success`, `TargetUsername`, `TargetDomainName`, `TargetSid`, `SourceUsername`, `SourceDomainName`, `SourceSid`, `AuthenticationPackageName`, `WorkstationName`, `IpAddress`, `IpPort`, `Status`, `SubStatus`, `LogonGUID`, `LogonProcessName`, `RawLogonType`, `SourceLogonID`, `TargetLogonID` | `agent`, `session` |
| `logout_event` | `TargetUsername`, `TargetDomainName`, `TargetSid`, `RawLogonType`, `TargetLogonID` | `agent`, `session` |
| `dns_query` | `QueryName`, `QueryType`, `QueryStatusCategory`, `IpAddresses`, `TextRecords`, `QueryStatus`, `QueryResults`, `Image`, `User` | `agent`, `session`, `process_windows` |
| `user` | `TargetUserName`, `TargetDomainName`, `TargetUserID`, `SourceUserID`, `SourceUserName`, `SourceDomainName`, `SourceLogonID`, `SourcePrivilegelist`, `TargetSAMName`, `TargetDisplayName`, `TargetPrincipalName`, `TargetHomeDirectory`, `TargetHomePath`, `TargetScriptPath`, `TargetProfilePath`, `TargetUserWorkstations`, `TargetPasswordLastSet`, `TargetAccountExpires`, `TargetPrimaryGroupId`, `TargetAllowedToDelegateTo`, `UserAccountControl`, `SIDHistory`, `NewUserName`, `OperationType` | `agent`, `session` |
| `group` | `GroupName`, `DomainName`, `GroupID`, `SourceUserID`, `SourceUserName`, `SourceDomainName`, `SourceLogonID`, `SourcePrivilegelist`, `TargetSAMName`, `SIDHistory`, `OldGroupType`, `NewGroupType`, `TargetMemberName`, `TargetMemberID`, `OperationType` | `agent`, `session` |
| `amsi_scan` | `AppName`, `ContentName`, `TextPayload`, `Image` | `agent`, `session`, `process_windows` |
| `service` | `ServiceName`, `IsRemote`, `Image`, `ServiceStartType`, `ServiceStartTypeStr`, `ServiceCommandLine`, `ServiceType`, `ServiceTypeStr`, `ServiceAccount`, `ControlCode`, `ControlCodeStr`, `SourceUserID`, `SourceUserName`, `SourceDomainName`, `OperationType` | `agent`, `session`, `process_windows` |
| `scheduled_task` | `TaskName`, `TaskPath`, `Image`, `SourceUserName`, `SourceUserId`, `SourceDomainName`, `IsRemote`, `TaskContent`, `SourceLogonId`, `ClientProcessId`, `RpcCallLocality`, `SpawnedProcessPid`, `ProcessPriority`, `OperationType`, `FirstActionCommandLine`, `NumberOfTriggers`, `NumberOfActions`, `TaskCommands`, `PrincipalUserId`, `LogonType`, `RunLevel`, `PrincipalGroupId`, `TaskEnabled`, `TaskHidden`, `ExecutionTimeLimit`, `TaskPriority` | `agent`, `session`, `process_windows` |
| `eventlog` | `LogName`, `EventID` | `agent`, `session`, `process_windows`, `eventlog` |
| `win32k_getasynckeystate` | `ProcessId`, `Image`, `MsSinceLastKeyEvent`, `BackgroundCallCount` | `agent`, `session`, `process_windows` |
| `win32k_registerrawinputdevices` | `ProcessId`, `Image`, `UsagePage`, `UsagePageStr`, `ReturnValue`, `UsageId`, `UsageIdStr`, `WindowsCount`, `VisibleWindowsCount`, `StartModuleName`, `Flags`, `FlagsStr`, `ThreadInfoFlags`, `StartAddressProtection` | `agent`, `session`, `process_windows` |
| `win32k_setwindowshookex` | `ProcessId`, `Image`, `HookLibrary`, `HookFunction`, `ReturnValue`, `FilterType`, `FilterTypeStr` | `agent`, `session`, `process_windows` |
| `file_written_executable` | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `file_written_pdf` | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `ldap_request` | `BaseDN`, `BindId`, `Filter`, `RequiredAttributes`, `SourceIp`, `SourcePort` | `agent`, `session` |
| `msi_installation` | `Hashes`, `InvalidSignatureDetails`, `MsiPath`, `MsiSignatureRootDisplayName`, `MsiSignatureRootIssuerName`, `MsiSignatureRootSerialNumber`, `MsiSignatureRootThumbprint`, `MsiSignatureRootThumbprintSha256`, `MsiSignatureSignerDisplayName`, `MsiSignatureSignerIssuerName`, `MsiSignatureSignerSerialNumber`, `MsiSignatureSignerThumbprint`, `MsiSignatureSignerThumbprintSha256`, `Signature`, `SignatureDetails`, `SignatureStatus`, `Signed`, `SourceImage`, `TargetImage`, `md5`, `sha1`, `sha256` | `agent`, `session` |
| `primary_token_change` | `Image`, `NewIntegrityLevel`, `NewUser`, `NewUserSID`, `SourceProcessCommandLine`, `SourceProcessCompany`, `SourceProcessCurrentDirectory`, `SourceProcessDescription`, `SourceProcessFileVersion`, `SourceProcessGrandparentCommandLine`, `SourceProcessGrandparentImage`, `SourceProcessGrandparentIntegrityLevel`, `SourceProcessHashes`, `SourceProcessImage`, `SourceProcessImphash`, `SourceProcessIntegrityLevel`, `SourceProcessInternalName`, `SourceProcessInvalidSignatureDetails`, `SourceProcessLegalCopyright`, `SourceProcessLogonId`, `SourceProcessMd5`, `SourceProcessName`, `SourceProcessOriginalFileName`, `SourceProcessPETimestamp`, `SourceProcessParentCommandLine`, `SourceProcessParentImage`, `SourceProcessParentIntegrityLevel`, `SourceProcessProduct`, `SourceProcessProductVersion`, `SourceProcessSha1`, `SourceProcessSha256`, `SourceProcessSignature`, `SourceProcessSignatureDetails`, `SourceProcessSignatureRootDisplayName`, `SourceProcessSignatureRootIssuerName`, `SourceProcessSignatureRootSerialNumber`, `SourceProcessSignatureRootThumbprint`, `SourceProcessSignatureRootThumbprintSha256`, `SourceProcessSignatureSignerDisplayName`, `SourceProcessSignatureSignerIssuerName`, `SourceProcessSignatureSignerSerialNumber`, `SourceProcessSignatureSignerThumbprint`, `SourceProcessSignatureSignerThumbprintSha256`, `SourceProcessSignatureStatus`, `SourceProcessSigned`, `SourceProcessSize`, `SourceProcessUser`, `SourceProcessUserSID` | `agent`, `session`, `process_windows` |
| `volume_shadow_copy` | `ForcedDelete`, `Image`, `Kind`, `NewSize`, `NewSizePercent`, `ObjectType`, `SnapshotVolume`, `StorageVolume` | `agent`, `session`, `process_windows` |
| `wmi_event` | `Consumer`, `Destination`, `EventNamespace`, `EventType`, `Filter`, `Name`, `Operation`, `Query`, `Type`, `User` | `agent`, `session` |
| `etwti_keinsertqueueapc` | `ApcArgument1Address`, `ApcArgument1Function`, `ApcArgument1Module`, `ApcRoutineAddress`, `ApcRoutineFunction`, `ApcRoutineModule`, `Image`, `IsKernelCaller`, `IsRemote`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessId`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID`, `TargetThreadAlertable`, `TargetThreadId`, `ThreadId` | `agent`, `session`, `process_windows` |
| `etwti_ntmapviewofsection` | `AllocationType`, `AllocationTypeStr`, `BaseAddress`, `Image`, `IsKernelCaller`, `IsRemote`, `ProtectionMask`, `ProtectionMaskStr`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessId`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID`, `ThreadId`, `ViewSize` | `agent`, `session`, `process_windows` |
| `etwti_ntprotectvirtualmemory` | `BaseAddress`, `BaseAddressFunction`, `BaseAddressModule`, `Image`, `IsKernelCaller`, `IsRemote`, `PreviousProtectionMask`, `PreviousProtectionMaskStr`, `ProtectionMask`, `ProtectionMaskStr`, `RegionSize`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessId`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID`, `ThreadId` | `agent`, `session`, `process_windows` |
| `etwti_ntreadvirtualmemory` | none of its own | `agent`, `session`, `process_windows`, `etwti_memory_copy` |
| `etwti_ntresumeprocess` | none of its own | `agent`, `session`, `process_windows`, `etwti_process_state` |
| `etwti_ntresumethread` | none of its own | `agent`, `session`, `process_windows`, `etwti_thread_state` |
| `etwti_ntsetcontextthread` | `ContextFlags`, `ContextFlagsStr`, `ContextMask`, `Fp`, `FpFunction`, `FpModule`, `Image`, `IsKernelCaller`, `Pc`, `PcFunction`, `PcModule`, `R8`, `R8Function`, `R8Module`, `R9`, `R9Function`, `R9Module`, `Rax`, `RaxFunction`, `RaxModule`, `Rbp`, `RbpFunction`, `RbpModule`, `Rcx`, `RcxFunction`, `RcxModule`, `Rdx`, `RdxFunction`, `RdxModule`, `Reg0`, `Reg0Function`, `Reg0Module`, `Reg1`, `Reg1Function`, `Reg1Module`, `Reg2`, `Reg2Function`, `Reg2Module`, `Reg6`, `Reg6Function`, `Reg6Module`, `Reg7`, `Reg7Function`, `Reg7Module`, `Rip`, `RipFunction`, `RipModule`, `Rsp`, `RspFunction`, `RspModule`, `Sp`, `SpFunction`, `SpModule`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessGuid`, `TargetProcessId`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessInvalidSignatureDetails`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessMinimalStackTrace`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessPETimestamp`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureDetails`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureRootThumbprintSha256`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSignatureSignerThumbprintSha256`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSize`, `TargetProcessStackTrace`, `TargetProcessUser`, `TargetProcessUserSID`, `TargetThreadId`, `ThreadId` | `agent`, `session`, `process_windows` |
| `etwti_ntsuspendprocess` | none of its own | `agent`, `session`, `process_windows`, `etwti_process_state` |
| `etwti_ntsuspendthread` | none of its own | `agent`, `session`, `process_windows`, `etwti_thread_state` |
| `etwti_ntwritevirtualmemory` | none of its own | `agent`, `session`, `process_windows`, `etwti_memory_copy` |
| `etwti_psimpersonateclient` | `CurrentTokenElevationType`, `CurrentTokenImpersonationLevel`, `CurrentTokenIntegrityLevel`, `CurrentTokenIsElevated`, `CurrentTokenLogonId`, `CurrentTokenSessionId`, `CurrentTokenType`, `CurrentTokenUserSid`, `Image`, `PreviousTokenElevationType`, `PreviousTokenImpersonationLevel`, `PreviousTokenIntegrityLevel`, `PreviousTokenIsElevated`, `PreviousTokenLogonId`, `PreviousTokenSessionId`, `PreviousTokenType`, `PreviousTokenUserSid`, `ThreadId` | `agent`, `session`, `process_windows` |
| `filesystem_event` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_create` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_download` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_read` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_remove` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_rename` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_shadowcopy` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_write` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_written_antivirus` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_written_executable` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `filesystem_written_pdf` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `file_event` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `file_windows` |
| `named_pipe` (*undocumented*) | `Image`, `Kind`, `MinimalStackTrace`, `PipeName`, `StackTrace` | `agent`, `session`, `process_windows` |
| `network_event` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `network_windows` |
| `ps_script` (*undocumented*) | none of its own | `agent`, `session`, `process_windows`, `powershell` |

#### Linux (`product: linux`)

14 categories. A category marked *undocumented* is not in HarfangLab's documentation; its stock rules or its API's list of log sources (`GET SigmaRule/logsources/`) name it ([opentidehq/opentide#4200](https://github.com/opentidehq/opentide/issues/4200)).

| Category | Fields | Families |
|----------|--------|----------|
| `process_creation` | `Image`, `CommandLine`, `CurrentDirectory`, `md5`, `sha1`, `sha256`, `User`, `RealUsername`, `EffectiveUsername`, `SavedUsername`, `RealGroup`, `EffectiveGroup`, `SavedGroup`, `ParentImage`, `ParentCommandLine`, `GrandparentImage`, `GrandparentCommandLine`, `Ancestors`, `MemfdName`, `Group`, `Hashes`, `IsKernelProcess`, `Name`, `NewProcessName`, `ParentIsKernelProcess`, `Path`, `Stdin`, `StdinPath`, `Stdout`, `StdoutPath`, `Type`, `Username`, `a0`, `a1`, `a10`, `a11`, `a12`, `a13`, `a14`, `a15`, `a16`, `a17`, `a18`, `a19`, `a2`, `a20`, `a3`, `a4`, `a5`, `a6`, `a7`, `a8`, `a9` | `agent`, `process_linux` |
| `process_ptrace` | `SourceImage`, `SourceProcessId`, `TargetImage`, `TargetProcessId`, `PtraceRequest`, `PtraceRequestStr`, `PtraceOptions`, `PtraceOptionsStr`, `TargetIsChild`, `SourceProcessCommandLine`, `SourceProcessCurrentDirectory`, `SourceProcessGrandparentCommandLine`, `SourceProcessGrandparentImage`, `SourceProcessGuid`, `SourceProcessImage`, `SourceProcessMd5`, `SourceProcessName`, `SourceProcessParentCommandLine`, `SourceProcessParentImage`, `SourceProcessSha1`, `SourceProcessSha256`, `SourceProcessSize`, `SourceProcessUser`, `TargetProcessCommandLine`, `TargetProcessCurrentDirectory`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGuid`, `TargetProcessImage`, `TargetProcessMd5`, `TargetProcessName`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSize`, `TargetProcessUser` | `agent`, `process_linux` |
| `bpf_event` | `Image`, `Kind`, `InstructionCount`, `BpfDump`, `ProgramLoaded`, `ProgramType`, `ProgramTypeStr`, `ProgramFlags`, `ProgramFlagsStr`, `ExpectedAttachType`, `ExpectedAttachTypeStr`, `FunctionHooked` | `agent`, `process_linux` |
| `library_event` | `Image`, `ImageLoaded`, `ImageSize`, `Hashes` | `agent`, `process_linux`, `library_unix` |
| `filesystem_event` | `Kind`, `Path`, `TargetPath`, `Mode`, `PrettyMode`, `OldMode`, `PrettyOldMode`, `Uid`, `Gid`, `FileMd5`, `FileSha1`, `FileSha256`, `FileSize`, `FileType`, `Permissions` | `agent`, `process_linux` |
| `network_connection` | `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `DestinationPort`, `Protocol`, `ProtocolNumber`, `Initiated`, `SourceIp`, `SourceIsIpv6`, `SourcePort` | `agent`, `process_linux`, `network_unix` |
| `network_listen` | `Address`, `Port`, `Image` | `agent`, `process_linux` |
| `network_rawsocket` | `SocketFamily`, `SocketType`, `SocketProtocol`, `Image` | `agent`, `process_linux` |
| `login_event` | `Success`, `Kind`, `TargetUid`, `TargetUsername`, `TargetGid`, `TargetGroup`, `SourceUsername`, `SourceHost`, `Tty` | `agent`, `process_linux` |
| `logout_event` | `TargetUid`, `TargetUsername`, `TargetGid`, `TargetGroup`, `SourceUsername`, `SourceHost`, `Tty` | `agent`, `process_linux`, `account_linux` |
| `url_request` | `RequestUrl`, `RequestUrlScheme`, `RequestUrlHost`, `RequestUrlPort`, `RequestUrlPath`, `RequestUrlQueryParams`, `RequestUrlUsername`, `RequestUrlPassword`, `RequestUrlVerb` | `agent`, `process_linux` |
| `dns_query` | `QueryName`, `QueryType`, `QueryStatusCategory`, `IpAddresses`, `TextRecords`, `Image`, `User` | `agent`, `process_linux` |
| `driver_load` | `DriverMd5`, `DriverSha1`, `DriverSha256`, `Hashes`, `Image`, `ImageLoaded`, `ImageSize`, `LoadedFromMemory`, `ModuleName`, `SignatureDetails`, `SignatureHashAlgorithm`, `SignatureTrustedKey`, `Signed`, `TaintFlags`, `TaintFlagsStr`, `md5`, `sha1`, `sha256` | `agent`, `process_linux` |
| `auth_event` (*undocumented*) | none of its own | `agent`, `process_linux`, `account_linux` |

#### macOS (`product: macos`)

9 categories. A category marked *undocumented* is not in HarfangLab's documentation; its stock rules or its API's list of log sources (`GET SigmaRule/logsources/`) name it ([opentidehq/opentide#4200](https://github.com/opentidehq/opentide/issues/4200)).

| Category | Fields | Families |
|----------|--------|----------|
| `process_creation` | `Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `ParentCommandLine`, `GrandparentImage`, `GrandparentCommandLine`, `md5`, `sha1`, `sha256`, `Ancestors`, `RealUsername`, `EffectiveUsername`, `RealGroup`, `EffectiveGroup`, `CdHash`, `Signed`, `SignatureTeamId`, `SignatureSigningId`, `CodesigningFlags`, `CodesigningFlagsStr`, `IsPlatformBinary`, `Hashes`, `Name`, `NewProcessName`, `Path`, `Username` | `agent`, `process_macos` |
| `library_event` | `Image`, `ImageLoaded` | `agent`, `process_macos`, `library_unix` |
| `filesystem_event` | `Kind`, `Path`, `TargetPath`, `Mode`, `PrettyMode`, `OldMode`, `PrettyOldMode`, `Uid`, `Gid`, `FileMd5`, `FileSha1`, `FileSha256`, `FileSize` | `agent`, `process_macos`, `file_macos` |
| `network_connection` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User` | `agent`, `process_macos`, `network_unix` |
| `login_event` | `Success`, `LoginMethod`, `TargetUsername`, `SourceAddress`, `AutoUnlockType`, `GraphicalSessionId`, `LoginLoginFailureMessage`, `OpenDirectoryDBPath`, `OpenDirectoryNodeName`, `OpenDirectoryRecordName`, `OpenDirectoryRecordType`, `OpenSSHLoginResultType`, `ScreensharingAttachAuthenticationType`, `ScreensharingAttachAuthenticationUsername`, `ScreensharingAttachExistingSession`, `ScreensharingAttachViewerAppleID`, `TokenKerberosPrincipal`, `TokenPubkeyHash`, `TokenTokenID`, `TouchIDMode`, `Uid` | `agent`, `process_macos` |
| `logout_event` | `TargetUsername`, `LogoutMethod`, `SourceAddress`, `GraphicalSessionId`, `ScreensharingDetachViewerAppleID`, `Uid` | `agent`, `process_macos` |
| `file_create` (*undocumented*) | none of its own | `agent`, `process_macos`, `file_macos` |
| `file_event` (*undocumented*) | none of its own | `agent`, `process_macos`, `file_macos` |
| `filesystem_create` (*undocumented*) | none of its own | `agent`, `process_macos`, `file_macos` |

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline for `sigma`; unsupported for `yara`, where an applicable entry is `exclusion_unsupported`.
- **Target:** the [assembled document](#the-assembled-document): each entry is a selection `opentide_exclusion_<name>` (`-` written `_`), and `condition` becomes `(<condition>) and not 1 of opentide_exclusion_*`. A selection of the rule MUST NOT start with `opentide_exclusion_` (`exclusion_duplicate`).
- **Operators:** all five: no modifier, `contains`, `startswith`, `endswith`, `cidr`, all in the tenant's [modifiers](#modifiers). Sigma compares without case by default ([Sigma modifiers](https://sigmahq.io/docs/basics/modifiers.html)). In a value `\`, `*` and `?` are escaped. One entry holds a field with one operator once; a second is `exclusion_invalid`.
- **Missing fields:** a selection on an absent field does not match, so the event stays.
- **`raw`:** unsupported: the condition is over selections, not text.
- **Diagnostics** on an added selection or on the added part of the condition are reported on the entry as `exclusion_query`.
- **Not used:** HarfangLab's own whitelists. Whether one can be limited to one rule through the API is **(unverified)**, and the selection needs none.
- **Goldens:** [harfanglab.yaml](../../fixtures/exclusions/compiled/harfanglab.yaml).

### `yara` (HarfangLabYara)

A `yara` object takes one of two forms.

**Signature form.** A [`YaraSignature`](../languages/yara-1.0.md#yarasignature):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `signature` | string | yes | A whole YARA text: imports, then one or more YARA rules, written out in the block. Deploy sends it as the YaraFile `content`, verbatim. |

The author writes every meta line, `context` included. Deploy adds and rewrites nothing.

**Decomposed form.** Deploy builds one YARA rule. The rule name is the Tide rule `name` lowercased, with non-alphanumeric characters turned into `_`, and prefixed with `rule_` when it would start with a digit. Meta `id` is `metadata.uuid`.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `meta` | [YaraMeta](#yarameta) | yes | Scan context, OS, and optional score override. |
| `strings` | string | optional | YARA string section body, one definition per line, without the `strings:` header. When it is absent, the rule has no `strings:` section, which YARA allows. When it is present and holds no string definition (empty, blank, or only comments), the rule has an empty `strings:` section, which YARA refuses: `yara_parse_error`. |
| `condition` | string | yes | YARA condition body, without the `condition:` header. |
| `imports` | list[string] | optional | YARA modules (`pe`, `elf`). Each becomes `import "<module>"`. Any module the [YARA language](../languages/yara-1.0.md#modules) knows; one outside the [profile](#yara-profile)'s confirmed set is a warning. |

#### `yara.meta`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `context` | list[string] | yes | Scan contexts. The value `file` is rewritten from `os`, each OS in the order written: `Windows` → `file.pe`, `MacOS` → `file.macho`, `Linux` → `file.elf`, so `os: [Windows, Linux]` writes `file.pe,file.elf`. Other context values are kept in place. |
| `os` | string \| list[string] | yes | `Windows`, `MacOS`, or `Linux`, spelled so, or a non-empty list of them; a value, alone or in a list, may join several with commas and no blanks (`'Windows,Linux'`), and names the systems it joins. No system is named twice (`harfanglab_yara_os`). Any other system is refused: `Plan9`, `windows`, the empty string (`'Windows,'`), and a system with a blank beside its comma (`'Windows, Linux'`). Written to meta `os`, the systems joined with commas (`os = "Windows,Linux"`): `os: 'Windows,Linux'` and `os: [Windows, Linux]` deploy the same rule. A HarfangLab 6.3.25 tenant reads a comma-joined meta `os` as several systems, and 51 of its stock YARA files join systems so ([opentidehq/opentide#4600](https://github.com/opentidehq/opentide/issues/4600)). **Unverified:** whether the tenant takes a blank beside a comma. |
| `arch` | list[string] | optional | Architectures, joined with commas. |
| `score` | string \| integer | optional | `Informational`, `Low`, `Medium`, `High`, or `Critical`, or an integer from 0 to 100 (`harfanglab_yara_score`). An integer is written as the meta `score`; a known word overrides the score taken from `response.alert_severity` with its value from the [severity table](#action-maturity-and-confidence). An unknown word falls back to that severity, then to 50. |
| `classification` | string | optional | Free-form classification written to meta. |

Author meta uses `metadata.author`, then `metadata.organisation.name`. `metadata.created` and `metadata.modified` are written when set. Public references are joined into meta `references`.

The language server checks the decomposed form as the rule deploy assembles it, byte for byte: the `import` lines, the derived rule name, every generated meta line with deploy's escaping (including the fields deploy writes unescaped), and the two bodies. Each diagnostic maps back to the authored field it comes from: `strings`, `condition`, `imports`, `meta`, `tags`, a rule field such as `name` or `references`, or the `yara` key when no authored field applies. A diagnostic is never dropped because its position falls in generated text.

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code:

| Code | Constraint |
|------|------------|
| `harfanglab_rule_kind` | `sigma` and `yara` are not both set. |
| `harfanglab_yara_form` | A `yara` object sets `signature`, or the decomposed keys, not both. |
| `harfanglab_yara_section_header` | Decomposed form: `strings` and `condition` contain no `strings:`, `condition:`, or `rule` header. Deploy writes the headers. |
| `harfanglab_yara_import` | Decomposed form: each `imports` entry is a module the [YARA language](../languages/yara-1.0.md#modules) knows. |
| `harfanglab_sigma_name` | Sigma block: the Tide rule `name`, which deploy sends as the Sigma rule name, is at most 100 characters, counted as Unicode scalar values (opentide's unit; HarfangLab's is unverified, see [Requirements](#requirements)). |
| `harfanglab_sigma_group_mixed` | Sigma block: under one selection `name`, either every entry sets `group` or none does. |
| `harfanglab_sigma_empty` | Sigma block: a selection's `group`, and `logsource.service`, when present, are not the empty string. An empty `group` names no group, and an empty `service` names no event log. |
| `harfanglab_yara_os` | Decomposed form: each system a `meta.os` names, every value, alone or in a list, split at its commas, is `Windows`, `MacOS`, or `Linux` (case-sensitive); a list is not empty, and no system is named twice, within a value or across a list (`'Windows,Windows'`, `['Windows,Linux', Linux]`). A system with a blank beside its comma is refused with a message that says to join systems with no blanks. |
| `harfanglab_yara_score` | Decomposed form: an integer `meta.score` is from 0 to 100. |
| `harfanglab_yara_rule_name` | Decomposed form: the YARA rule name deploy derives from the rule `name` is not a YARA keyword, keeps only ASCII letters, digits, and `_`, and is at most 128 characters. A name such as `Condition` derives `condition`, `Détection` keeps `é`, and a 140-character name derives a 140-character identifier. YARA-X refuses the first two; the 128-character bound is kept so that the derived name stays one libyara takes too. |

### YARA profile

The [HarfangLab profile](../languages/yara-1.0.md#platform-profiles) of the YARA language: `yara_x_syntax: refused`, engines YARA 4.5, 4.3, and 4.2, UTF-8, no size limit, one or more YARA rules per `signature`, and confirmed modules `pe`, `elf`, `math`, `hash`, `time`, `dotnet`, `string`, and `macho`.

This section answers the YARA questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68), as [Sigma language and dialect](#sigma-language-and-dialect) answers the Sigma ones. HarfangLab's [public page on the YARA engine](https://harfanglab.io/edr/signatures-engine-yara/) names no version and no module (read 2026-12-23). Its 6.3.25 documentation, which ships with the product, names both; opentide's issues are the citable record of it.

| Question of #68 | Answer |
|-----------------|--------|
| The engine and version HarfangLab agents run | **YARA 4.x, which is libyara, not YARA-X**: 4.5 on agent 3.7 or later, 4.3 or 4.2 on older agents ([opentidehq/opentide#4214](https://github.com/opentidehq/opentide/issues/4214)). opentide still checks the text as [YARA-X 1.x](../languages/yara-1.0.md#language) compiles it, for every platform, and the profile covers the difference in both directions: syntax only YARA-X has is the error `yara_x_only_syntax`, and what YARA added after 4.2 is the warning `yara_engine_version` ([engine versions](../languages/yara-1.0.md#engine-versions)). |
| The modules `imports` may take | Any of the 14 modules the [YARA language](../languages/yara-1.0.md#modules) knows; another is the error `harfanglab_yara_import` (`yara_unknown_module` in a `signature`). Eight are confirmed: `pe`, `elf`, `math`, `hash`, `time`, `dotnet`, `string`, and `macho`, the last three listed by HarfangLab's documentation ([opentidehq/opentide#4221](https://github.com/opentidehq/opentide/issues/4221)). Any other is the warning `yara_module_unconfirmed`. HarfangLab's `pe` lacks `pe.is_signed` and nine members of `pe.signatures[i]`: `yara_unknown_module_member` ([opentidehq/opentide#4213](https://github.com/opentidehq/opentide/issues/4213)). |
| Whether `strings` may be empty | **A rule may have no strings; the key is then left out.** The decomposed form without `strings` deploys a rule with no `strings:` section ([opentidehq/opentide#4222](https://github.com/opentidehq/opentide/issues/4222)), and a `signature` may hold such a rule. A `strings` that is present and defines nothing is `yara_parse_error`: YARA has no empty `strings:` section. |

`can_validate` stays `false`: these answers define what the offline checker reports, and no tenant check of a rule exists ([query validation](#query-validation)).

While `yara_x_syntax` is `refused`, [YARA-X-only syntax](../languages/yara-1.0.md#yara-x-only-syntax) in `yara.signature` or the rule the decomposed form assembles is the error `yara_x_only_syntax`. A HarfangLab 6.3.25 tenant refuses a rule with a YARA-X `with` declaration ([opentidehq/opentide#4600](https://github.com/opentidehq/opentide/issues/4600)); it is the one YARA-X-only construct tried there, and the others are refused on the same ground, that the agents run libyara. The profile moves to `allowed` once HarfangLab documents YARA-X, or a live deploy confirms every supported agent takes that syntax ([RFC 0020](../../rfcs/0020-yara-x-reference-language.md)). The other YARA errors are YARA-X's, under every profile, but for the `pe` members HarfangLab's agents lack.

A rule may use `filepath`, a string its agents set to the scanned file's path ([opentidehq/opentide#4212](https://github.com/opentidehq/opentide/issues/4212)).

Every non-private rule of a `signature` SHOULD set meta `context`. A missing `context` is `yara_meta_missing`. A value that is not a comma-joined list, without blanks, of `file`, `memory`, `process`, `thread`, `file.pe`, `file.elf`, `file.macho`, and `file.pdf` is the `harfanglab_yara_context` [advisory](../validation.md#platform-advisories). `process` and `thread` are HarfangLab's documented defaults, and `file.pdf` is in the rules it ships ([opentidehq/opentide#4211](https://github.com/opentidehq/opentide/issues/4211)). `file`, `memory`, and `file,memory` are the values HarfangLab's published rules use. `file.pe`, `file.elf`, and `file.macho` are the values the decomposed form's `os` rewrite writes, alone or with others (`file.pe,memory`). The advisory applies to the decomposed form too, on the `context` deploy writes. A present `context` that is not a string is the advisory, not `yara_meta_missing`.

### Advisories

[Platform advisories](../validation.md#platform-advisories) of a HarfangLab block, warnings that never fail validation. `harfanglab_yara_context` is in the [YARA profile](#yara-profile).

| Code | Condition |
|------|-----------|
| `harfanglab_rule_name_duplicate` | Two Tide rules of the workspace whose HarfangLab blocks are of the same kind, both `sigma` or both `yara`, have the same `name`, compared exactly as written (no trimming, no case folding). HarfangLab lets two rules of one kind share a name, so both live on a tenant and nothing tells them apart. Rules of different kinds do not count: a Sigma rule and a YARA file named alike are [another case](#a-rule-of-the-other-kind-left-on-the-tenant). Reported on the later rule in index order, the order of [`duplicate_id`](../validation.md#codes), at `name`, naming the earlier rule's path. Computed over the workspace index in every scope, so a scoped run reports a rule whose namesake lies outside the scope ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224)). |
| `harfanglab_block_not_stable` | `action` is `Alert & Block` or `Alert, Block & Quarantine`, and `maturity` is not `Stable` (the default `Experimental` included). HarfangLab blocks and quarantines only with a stable rule, so the rule only alerts. Reported at `configurations.harfanglab.action`. |

### Tenant setup

HarfangLab keeps Sigma rule sources and YARA file sources apart, each with its own source id, and [opentide#4207](https://github.com/opentidehq/opentide/issues/4207) reports that a write naming a source of the other kind is answered 404. A HarfangLab tenant's `[tenants.setup]` therefore names a source per kind. This section specifies the source keys only; the tenant's other setup keys are not specified here.

| `tenants.setup` field | Type | Required | Default | Meaning |
|-----------------------|------|----------|---------|---------|
| `sigma_source_id` | string | no | none | The id of the tenant's Sigma rule source. Sent as `source_id` in a `SigmaRule` body, and never in a `YaraFile` body. |
| `yara_source_id` | string | no | none | The id of the tenant's YARA file source. Sent as `source_id` in a `YaraFile` body, and never in a `SigmaRule` body. |
| `source_id` | string | no | none | **Deprecated.** While it is set, it is the fallback for a kind whose own key is not set. |

- A write MUST NOT send one kind's source id with the other kind.
- Where `source_id` is set, an implementation MUST use it for a kind whose own key is not set, and validation MUST warn `harfanglab_source_id_deprecated`. The warning does not stop a deploy.
- A rule of a kind with neither its own key nor a `source_id` on its tenant MUST fail to compile with `compile_missing_field`, naming the key to set (`sigma_source_id` or `yara_source_id`). The other kind's key never counts. A rule being deleted (`DELETION`) sends no body and never fails `compile_missing_field`; a YARA file is still not deleted on a tenant with no YARA source ([YARA files](#yara-files)). This is a breaking change: before 1.16 such a rule was sent with `source_id: null`.
- A tenant that sets `source_id` alone while its two kinds have different sources writes one kind to a source of the other kind. Setting both new keys is the repair.
- Validation MUST report a source a deploy would miss, before the deploy compiles, as an error with the code `missing_field` ([validation](../validation.md#platform-setup)); a blank value counts as unset:
  - **No source.** A tenant that sets none of `sigma_source_id`, `yara_source_id` and `source_id`, whether or not a rule targets it. Reported at the tenant's `setup.sigma_source_id`, naming both keys.
  - **No source of a kind** ([opentidehq/opentide#4371](https://github.com/opentidehq/opentide/issues/4371)). A tenant that sets a source of one kind only, while the workspace holds a rule whose HarfangLab block is of the other kind and whose status deploys a body (not mapped to `DELETION` or `INERT`): neither the kind's key nor `source_id` is set. Every tenant of the platform counts, whatever its strategies, since a rule's status changes over its life. Reported once per tenant and kind, at the tenant's missing key, naming the key and the rules of that kind. A tenant with no source at all is reported once, as **No source**, not again per kind.

### Deploy

| Block status strategy | HarfangLab result |
|-----------------------|-------------------|
| `DISABLEMENT` | Written disabled: `global_state: disabled`, `block_on_agent: false`, `quarantine_on_agent: false` for both kinds, and `enabled: false` for a Sigma rule. A Sigma rule is created or updated; a YARA file is only updated, only where the tenant holds it, and never created. |
| `DELETION` | The Sigma rule deleted by `metadata.uuid`; the YARA file deleted by its id, only on a tenant with a YARA source. |
| any other | Sigma: create or update by `metadata.uuid`. YARA: create, adopt, or update by its id. |

The `source_id` of the body is the [tenant setup](#tenant-setup) key of the block's kind. A HarfangLab tenant takes both kinds of rule: the block's `sigma` or `yara` key alone selects the compiler and the HarfangLab endpoint (`SigmaRule` or `YaraFile`), for create, update, and delete. A tenant configuration carries no rule kind; an implementation MUST NOT skip or fail a rule because of a tenant setting about its kind.

#### Sigma rules

A Sigma rule is addressed at `<endpoint><uuid>/`, the uuid one path segment: an update is a `PUT` there, a delete a `DELETE` there, and a `PUT` the tenant answers 404 is followed by a `POST` to `<endpoint>` whose body carries the uuid as `id`. A Sigma rule keeps no deployment state. A `DELETE` answered with a 404 whose JSON has a string `detail` is `skipped`, already gone, as [deployment](../deployment.md) says; any other 404, a page or an empty answer, fails the rule.

#### YARA files

The tenant assigns a YARA file's id and ignores the `id` opentide sends on create ([opentide#4194](https://github.com/opentidehq/opentide/issues/4194)), so a YARA file is not addressed by `metadata.uuid`. HarfangLab therefore [adopts](../deployment-state.md#adoption) for YARA files, and for them only: the [deploy decisions](../deployment-state.md#deploy-decisions), rows 3b, 4, and 7 included, apply as written there, with the marker and listing below, except that a 404 alone does not prove a file gone (also below). Before 1.18 this spec said a YARA file is created under the uuid ([opentide#3574](https://github.com/opentidehq/opentide/issues/3574)); that rested on the tenant keeping the id sent.

**Marker.** A meta entry `id = "<uuid>"` of a rule in the `content`, the uuid the rule's lowercase canonical `metadata.uuid`: a rule-text field, matched as [adoption](../deployment-state.md#adoption) says, on the value of a meta entry named `id`. The uuid in a comment, a string, or another meta key is not a match. The decomposed form writes it. The signature form is sent verbatim, so its author writes it. A signature with no such entry carries no marker: it is created and its id recorded like any other, but no lookup ever adopts it, so a lost binding leaves its file on the tenant and the next create makes a second one.

**Listing.** `GET {url}/api/data/threat_intelligence/YaraFile/`, every page, with no filter parameter, once per tenant per run, made on the first YARA rule with no binding and cached. A candidate is an item whose returned `content` carries the marker **and** whose returned `source_id` equals the tenant's `yara_source_id` (or the deprecated `source_id` that stands for it). A server-side filter is never trusted: Django REST framework ignores a query parameter it does not know. The listing ends at the API's end marker; it is **incomplete**, and fails the lookup, when a page fails or does not read, when any item has no `id`, `content`, or `source_id` member (a member that is present but null, a file with no source for one, only keeps that item from being a candidate), when fewer items are read than a reported total, or when it reaches the cap of 1000 pages with more to read.

| Lookup | Result |
|--------|--------|
| Complete, no candidate | `PREVIEW`, `RELEASE`, `UNIVERSAL`: create. `DISABLEMENT`: skipped as not deployed (`external_id_missing`), no write. `DELETION`: `external_id_missing`, no write. |
| Complete, one candidate | Adopt it (`harfanglab_rule_adopted`): update, disable, or delete it, and record its id. |
| Complete, several candidates | The rule fails (`harfanglab_rule_duplicated`), naming every id, with no write. |
| Incomplete | The rule fails (`harfanglab_rule_lookup_failed`) with no write. |

**Id.** Deploy MUST record the `id` the create answer gives, as text, under `platforms.harfanglab.<tenant>`, and MUST NOT build it from the source id, the name, or any other value. The id is read from the entry that [decides the write](#the-writes-answer): a create answers a `status` list, and its id is `status[0].id`, a string, with no top-level `id` ([opentidehq/opentide#4595](https://github.com/opentidehq/opentide/issues/4595)); an answer with no `status` member, the rule echoed back as an update answers, gives its top-level `id`. A HarfangLab 6.3.25 tenant answered a YARA create `200` with `{"status": [{"status": true, "id": "<source id>-<file name>", "content": …, "code": null, "filename": …, "is_overwritten": false}]}`. The form of the id is the tenant's, never parsed. A create whose entry gives no non-empty string `id` fails the rule and records nothing; the next run's lookup finds the file by its marker. A rule read back (`GET YaraFile/<id>/`, the listing's items) carries its id at the top level.

**Recorded id.** Update, deploy verification, [drift](#drift-read-back), and delete address `YaraFile/<recorded id>/`. The name never addresses a file, so a renamed rule keeps its file, by the binding or else by the marker. A `PUT`, `GET`, or `DELETE` of a recorded id answered 404 with a JSON string `detail` is [row 3b](../deployment-state.md#deploy-decisions): the binding counts as absent and the lookup runs. Any other 404, a page or an empty answer, fails the rule.

**A 404 is not proof that the file is gone.** A source of the wrong kind answers 404 too ([opentide#4207](https://github.com/opentidehq/opentide/issues/4207)). After a recorded id is answered 404, the file counts as gone only when the complete listing holds that id in **no** source. When the listing holds it, in any source, the rule fails (`harfanglab_rule_lookup_failed`, naming the id and its source) with no write, and the binding is kept. So does it on a tenant with no YARA source configured: nothing is proven there. Once the file is proven gone, one candidate is written at its id, and with none only a deploy strategy (`PREVIEW`, `RELEASE`, `UNIVERSAL`) creates: a `DISABLEMENT` warns `external_id_missing` and writes nothing, and a `DELETION` counts as deleted.

**No YARA source, no `DELETE`.** The [ownership check](#pull-request-staging) needs the source of the rule's kind, so on a tenant with neither `yara_source_id` nor `source_id` a YARA `DELETION`, a retirement included and with or without a binding, sends no `DELETE`: the rule fails (`harfanglab_rule_lookup_failed`), keeps its binding, and writes nothing.

**Two deploys at once** of a rule with no binding can both find no file and both create one; the next lookup finds several and fails with no write.

**A change of kind.** When a rule changes from `yara` to `sigma`, the old YARA file is left on the tenant and is not retired automatically; it is removed by hand. Deploy reports it when the run has a complete listing ([A rule of the other kind left on the tenant](#a-rule-of-the-other-kind-left-on-the-tenant)). The Sigma rule is addressed by its uuid.

**Retirement.** A `DELETION`, or a prune of a retirable rule, never reports a file already gone on the strength of the rule's uuid. On a tenant with a YARA source, with a binding it deletes the recorded id, and a 404 is settled as above. Without one, the lookup decides; a deleted rule file that the diff still holds is looked up the same way ([deployment](../deployment.md#retiring-deleted-rules)). Where the content carries no marker and there is no binding, the result says the file was not found by a marker and is removed by hand, never that it is already gone.

**Body.** The [request bodies](#request-bodies). A YARA rule's `content` is `yara.signature` in the signature form, verbatim, and the assembled rule in the decomposed form. A body sent under `DISABLEMENT` never carries `block_on_agent: true`, and is only ever an update. That a YARA file takes the two agent flags and does not let `enabled` change is documentation-derived and unconfirmed ([opentide#4209](https://github.com/opentidehq/opentide/issues/4209)).

#### A rule of the other kind left on the tenant

A Tide rule is one kind. A change of kind, a `sigma` block replaced by a `yara` block or the reverse, writes the new kind at its own endpoint, and HarfangLab keeps the rule of the old kind live, under the same name: that was observed on a HarfangLab 6.3.25 tenant ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224)). Deploy reports it and never removes it.

- After it writes a YARA rule, under any strategy but `DELETION`, deploy MUST read `GET {url}/api/data/threat_intelligence/SigmaRule/{uuid}/` once, `uuid` the rule's `metadata.uuid`, and report:

  | Answer | Finding |
  |--------|---------|
  | HTTP 200, a JSON object whose `source_id` is the tenant's `sigma_source_id` (or the deprecated `source_id` where `sigma_source_id` is not set) | `harfanglab_rule_leftover`, a **warning**, naming the Sigma rule's id: a Sigma rule of this uuid is still live on the tenant; delete it there if the change of kind meant to replace it |
  | HTTP 200, a JSON object of another source, or with no `source_id` | `harfanglab_rule_leftover`, an **information** note naming the id: not this tenant's rule, so not opentide's to judge |
  | HTTP 404 whose JSON has a string `detail` | nothing |
  | Any other answer: another status, a page, an empty or unparsable answer, no answer | nothing; the check is skipped, never retried |

- A check MUST NOT fail the rule, change the run's exit code, write, delete, or change deployment state. A dry run, which sends nothing, checks nothing. A rule whose write failed is not checked.
- Deploy MUST NOT delete the rule of the other kind. HarfangLab documents that a change of kind keeps it, and whether it should go is the user's decision.
- After it writes a Sigma rule, under any strategy but `DELETION`, deploy MUST look in the tenant's [listing](#yara-files) for YARA files that carry the rule's [marker](#yara-files), meta `id = "<uuid>"` with `uuid` the rule's `metadata.uuid`, when that listing already ran in this run and is complete. It reports one finding per such file, naming the file's `id`:

  | File | Finding |
  |------|---------|
  | Its `source_id` is the tenant's `yara_source_id` (or the deprecated `source_id` where `yara_source_id` is not set) | `harfanglab_rule_leftover`, a **warning**: a YARA file of this uuid is still live on the tenant; delete it there if the change of kind meant to replace it |
  | Another source, or a null `source_id` | `harfanglab_rule_leftover`, an **information** note: not this tenant's file, so not opentide's to judge |

  A YARA file has no address by `metadata.uuid` (its id is the tenant's), so only the listing finds it. The check MUST NOT make a listing: with no listing in the run, or an incomplete one, there is no check and no finding. The listing is made by the YARA rules of the run ([YARA files](#yara-files)), so a run that deploys only Sigma rules never reports a YARA file left behind.

#### Request bodies

The body of a create (`POST`) and an update (`PUT`) is the same:

| Member | Sigma rule | YARA file | From |
|--------|:----------:|:---------:|------|
| `id` | — | ✓ | The rule's `metadata.uuid`, on the `PUT` and the `POST` alike. The tenant ignores it on create and the file is addressed by [its own id](#yara-files) |
| `name` | ✓ | ✓ | The rule's `name` |
| `content` | ✓ | ✓ | The [assembled document](#the-assembled-document), or the YARA text |
| `source_id` | ✓ | ✓ | The tenant's [source id of the kind](#tenant-setup) |
| `enabled` | ✓ | — | `false` under `DISABLEMENT`, else `true` |
| `global_state`, `block_on_agent`, `quarantine_on_agent` | ✓ | ✓ | The [action table](#action-maturity-and-confidence), or disabled |
| `hl_status` | ✓ | ✓ | The [maturity table](#action-maturity-and-confidence) |
| `rule_confidence_override` | when set | when set | The block's `confidence` |
| `rule_level_override` | when set | when set | The rule's `response.alert_severity` |

A body MUST NOT carry `overwrite`. On a HarfangLab 6.3.25 tenant, a create with `overwrite: true` stored the rule `stable` and ignored the requested level, confidence, and action (a new YARA file came out enabled with block and quarantine on), and answered a Sigma rule with an unknown field `200` without creating it; without `overwrite`, the valid requests were stored as asked and that Sigma rule was refused with HTTP 400 and the compiler's message ([opentidehq/opentide#4192](https://github.com/opentidehq/opentide/issues/4192)). A create ignores `enabled: false`, so `global_state: disabled` is what disables a new rule.

#### The write's answer

A create or update is deployed only when HarfangLab says it stored the rule. The answer that decides is that of the last write sent: a Sigma rule's `POST` when the `PUT` was answered 404, a YARA file's `POST` when row 3b leads to a create, else the `PUT`'s. An implementation reads one entry from it:

- an answer with a `status` member: the first element of that array, which is stored when its own `status` is `true`;
- an answer with no `status` member that is an object with a non-empty string `id`, the rule echoed back: stored;
- anything else: no entry.

Any top-level `status` member decides, so an answer whose `status` is not an array with a first element holding a boolean `status` has no entry, even with an `id` beside it (`{"id": "x", "status": null}` fails the rule). This is a choice, stricter than the echoed-rule form and unconfirmed on a tenant; the body sent carries no top-level `status`, so a tenant echoing the rule back never answers one. An entry quoted as the reason has the request's credentials masked, as every quoted answer does, and is cut to its first 2,000 characters ([opentidehq/opentide#4296](https://github.com/opentidehq/opentide/pull/4296)).

The write is deployed when the HTTP status is 200 or 201 and the entry says stored. An entry whose `status` is `false`, or no entry, fails the rule, and the deploy's exit code with it, with the entry (or the start of the answer) as the reason, even under HTTP 200. Any other HTTP status fails the rule as before. HarfangLab was observed answering an invalid Sigma rule `200` with `{"status": [{"status": false, …}]}`, which was reported deployed ([opentidehq/opentide#4193](https://github.com/opentidehq/opentide/issues/4193)).

Recorded on a HarfangLab 6.3.25 tenant ([opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227), row 1): a create answers `200` with the `status` list; an update answers the rule echoed back, with a top-level `id`; every refusal seen was HTTP `400`, either `{"content": "<compiler message>"}` for a rule that does not compile or `{"<member>": ["<message>", …]}` for a member refused, and no `200` with `status: false` was seen there. A `400` fails the rule with the answer as the reason, so the compiler's message, or each member's messages, reaches the user. The `200` with `status: false` above stays a refusal. Any answer form other than these is a refusal, never a pass.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run, create, update, disable, and delete. The two kinds differ.

**Sigma rules** need no lookup and no adoption: the address is derived from the rule, the lower-case `metadata.uuid`, one path segment of `<endpoint><uuid>/` for the `PUT`, the `POST` after a `404`, and the `DELETE`. A rerun, or a second open change that deploys the same rule to the tenant, addresses the same remote rule.

**YARA files** adopt ([YARA files](#yara-files)). A rerun without the shard finds the file by its marker, meta `id` = the uuid in `content`, in the tenant's `yara_source_id`, by the listing above (one request per page, once per tenant per run; none when every rule has a binding), with `harfanglab_rule_adopted`, `harfanglab_rule_duplicated`, and `harfanglab_rule_lookup_failed`. A signature with no marker is found only through the record or the shard.

**The inflight id record.** A pull or merge request run records in `.opentide/inflight/deployment/<uuid>.json` under `platforms.harfanglab.<tenant>`, and under `changes.harfanglab.<tenant>` the change that holds it ([inflight id record](../deployment-state.md#inflight-id-record)): for a Sigma rule the derived address, the lower-case uuid; for a YARA file the id the tenant gave. A YARA binding is a state-backed one and is folded as such. A Sigma address follows the record's rule for platforms that keep no id: on a `PREVIEW`-only tenant it is always recorded, and on a tenant that accepts `RELEASE` only while production does not deploy it there.

**Retiring a closed pull request.** `retire-staging` removes the closed change from every list and retires a binding that no open and no merged change holds, as [closed without merging](../deployment-state.md#closed-without-merging) says, never deleting an id a shard or another record binds, or what the default-branch tip would deploy there on a tenant that accepts `RELEASE`. The tip deploys the copy only when the tip's rule has a `harfanglab` block of the copy's kind (`sigma` for a Sigma rule, `yara` for a YARA file) that targets this tenant; a kind mismatch means production does not deploy that copy, so it is retired after the ownership check. The duplicates of the record are retired too. A failed ownership check leaves the rule, removes this record's binding, and logs `staging_retired` as left; `staging_retire_failed` is only for a delete the vendor refused or an answer retire cannot read. For a binding that qualifies:

1. A recorded value equal to the rule's uuid: `GET {url}/api/data/threat_intelligence/SigmaRule/<uuid>/`, then, when that is not found, `GET .../YaraFile/<uuid>/`. Any other value is a YARA file's id: `GET .../YaraFile/<recorded id>/`. The recorded value is used exactly as recorded, never trimmed, case-folded, or re-encoded; a value that cannot be one path segment (empty, or holding `/`, `?`, `#`, `%`, or whitespace) is `staging_retire_failed` with nothing sent, and the entry is kept.
2. A `404` with a string `detail` is not found. A recorded value equal to the rule's uuid (a record written before YARA ids were stored) whose `SigmaRule/<uuid>/` and `YaraFile/<uuid>/` reads both answer not found counts as deleted only when the YARA [listing](#yara-files) also shows no file of this rule: complete, with no item carrying the rule's marker in the tenant's YARA source, because a YARA file's id can differ from the uuid. A tenant with no YARA source configured has no YARA source to hold one, and the two not-found answers suffice there. A listing that is incomplete or cannot be read is `staging_retire_failed`, and the entry is kept. When the complete listing holds two or more files carrying the rule's marker, it is `staging_retire_failed`, and the entry is kept: at most one of them is production's, and leaving them all would strand the others. When the complete listing holds exactly one file carrying the rule's marker on a tenant that accepts `RELEASE`, and the fetched default-branch tip holds the rule with a `yara` block that targets this tenant, that file is production's copy: the marker is the rule's uuid, and production adopts the file by it. The entry is then left as production deploys it: removed from this record and logged `staging_retired` as left, with nothing deleted, as the release guard for YARA files reads a copy of the tip's kind. Any other single marked file found is `staging_retire_failed`, and the entry is kept. Any other recorded Sigma rule then counts as deleted. A YARA file counts as deleted only when the [complete listing](#yara-files) holds the recorded id in no source; otherwise, and on a tenant with no YARA source, it is `staging_retire_failed` and keeps the binding. Any other failed read fails the binding.
3. A `200` must be the file or rule read: a JSON object whose `id`, read as text, equals the recorded value exactly, with a string `content` (YARA) and a `source_id` member. Any other `200`, or an answer that does not read, is `staging_retire_failed`: nothing is deleted and the entry is kept. A `200` that is that file or rule goes to the ownership check. When it passes, `DELETE {url}/api/data/threat_intelligence/<kind>/<recorded id>/` on the endpoint that answered. A `2xx` is deleted; a `404` with a string `detail` is read as in step 2. Any other answer is `staging_retire_failed` (error, exit 1) and keeps the binding.

**Ownership before delete.** A Sigma rule MUST carry the record's `object_uuid` as its id and answer the tenant's `sigma_source_id` (or `source_id`). A YARA file read by the recorded id MUST answer the tenant's `yara_source_id` (or `source_id`) and MUST carry the rule's [marker](#yara-files), meta `id = "<uuid>"`, in `content`, matched as adoption matches it. A rule that answers another source, or none, or a YARA file whose content lacks the marker, is left: a signature whose author wrote no meta `id` is never proven opentide's, so its staging copy is removed by hand. A `displaced` entry skips the marker requirement, since the shard proved ownership, and must still answer the YARA source.

**The release guard for YARA files.** On a tenant that accepts `RELEASE`, retire never deletes a YARA file whose rule the fetched default-branch tip holds with a `yara` block that targets this tenant: production adopts a file by its marker, so a staging copy carrying the marker is the file production will bind. For a `duplicates` entry the guard applies only while no shard binds the rule on that tenant. [Deployment state](../deployment-state.md#the-release-tenant-guard) exempts a state-backed platform's `duplicates` because production deploys the rule under its shard's id; with no shard binding, production adopts the file its lookup finds by the marker, which can be the duplicate. Such an entry is left, removed from this record, and logged `staging_retired` as left; once a shard binds the rule, a later sweep deletes a duplicate the shard does not bind. When two files carry one marker, the production lookup fails `harfanglab_rule_duplicated` with no write, naming both ids for the operator; that is the safe failure.

**The fold and stored YARA ids** ([opentidehq/opentide#4399](https://github.com/opentidehq/opentide/issues/4399)). A YARA binding whose value is not the rule's uuid is state-backed: the production fold moves it into the shard (or `displaced`, on a confirmed replacement), never into `duplicates`, and it is never recorded or compared as a derived address. Once in the shard, retire never deletes it (no shard binds the id is the first ownership check). A fold that compared a YARA id against derived (uuid) addresses would never match it and would move production's file to `duplicates`, where its marker would pass the ownership check; the release guard above is what keeps such a file. A record written before YARA ids were stored holds the rule's uuid for a YARA file; step 1 reads it under `SigmaRule/` and then `YaraFile/`, and it is retired as the address it names, under the same guards: a `YaraFile/<uuid>/` that answers `200` with the marker, on a tenant that accepts `RELEASE` where the fetched tip holds the rule with a `yara` block that targets this tenant, is production's file under the release guard above. It is left, never deleted, and the entry is removed from this record and logged `staging_retired` as left, as step 2 leaves production's copy.

**Not verified.** The list's and the read's member names, and the form of `source_id`: a read without them is `staging_retire_failed`, and a listing without them is incomplete and fails the lookup, which is the safe failure. That a route `404` carrying `detail` reads as not found. No live HarfangLab tenant has been run through a lookup or a retire.

### Query validation

| Check | HarfangLab |
|-------|------------|
| `opentide validate` (offline, analysis engine) | YARA: `yara.signature`, and the rule the decomposed form assembles, under the [YARA language](../languages/yara-1.0.md). Sigma: checked under [sigma-1.0](../languages/sigma-1.0.md)'s `harfanglab` dialect, on [the assembled document](#the-assembled-document). |
| `opentide validate query` (offline) | yes: the same YARA check, and a `.yar` or `.yara` file under the `harfanglab` profile; a `.sigma`, `.yml`, or `.yaml` file under the `harfanglab` dialect |
| `opentide validate query --live` | no (`supported: false`) |

### Doctor

`opentide doctor --live` checks a HarfangLab tenant without writing to it. HarfangLab has no sign-in of its own: the API token is the credential.

- `connectivity` reads one Sigma rule (`GET /api/data/threat_intelligence/SigmaRule/?limit=1`). `401` or `403` fails it as `authentication_failed`; any other status that is not `2xx` fails it as `tenant_refused`.
- `tenant_setup` runs once `connectivity` passed and checks the token's access to each kind, in this order:
  - It reads one YARA file (`GET /api/data/threat_intelligence/YaraFile/?limit=1`). `401` or `403` is the warning `harfanglab_yara_unreadable`, not a failure, since a workspace may deploy Sigma rules alone. Any other status that is not `2xx` fails the check. The read comes first, so its failure never hides a warning about the Sigma rules.
  - It sends `OPTIONS` to `/api/data/threat_intelligence/SigmaRule/`, then to `/api/data/threat_intelligence/YaraFile/`. The YARA request is not sent when the YARA read was refused.
  - `OPTIONS` is a read: the check never sends a write, since any write would change the tenant, and the tenant ignores a client id on create. An answer `2xx` whose JSON object has an `actions` object with a `POST` member confirms the token may create rules of that kind (Django REST Framework metadata lists `POST` only for a user allowed to create).
  - A `2xx` answer without that member, or an answer with another status that is not `5xx` or `401` (such as `403`, `404`, `405`, or `429` after retries), is the warning `harfanglab_write_unconfirmed`, once per kind, worded by what the tenant answered. It is never a failure: a tenant may not list its actions, and `deploy` is what finds out.
  - `5xx` or `401` on `OPTIONS` fails the check: the tenant setup could not be checked, and the finding names no permission.

| Code | Severity | Meaning |
|------|----------|---------|
| `harfanglab_yara_unreadable` | warning | The token may not read YARA files: a deploy of YARA rules with it is refused. |
| `harfanglab_write_unconfirmed` | warning | The token's permission to create rules of a kind is not confirmed by that endpoint's `OPTIONS` answer. |

The token's user needs a role that may read, create, update, and delete Sigma rules and YARA files, and read the telemetry for `opentide query`. HarfangLab 6.3's names for those permissions are not yet confirmed on a tenant, nor that it answers `OPTIONS` with Django REST Framework metadata; if it does not, a `2xx`, or a `4xx` other than `401`, without the metadata is the warning `harfanglab_write_unconfirmed`, not a failure. This section specifies no check of the sources a [tenant setup](#tenant-setup) names.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET {url}/api/data/threat_intelligence/SigmaRule/{uuid}/` for a Sigma rule; `GET .../YaraFile/{id}/` for a YARA file, `{id}` the binding's (the shard's, else on a `PREVIEW`-only tenant the inflight record's). With no binding, or a binding whose id is not found, the [lookup](#yara-files) runs and the read follows the one candidate; a recorded id that answers 404 and that the listing still holds, in any source, is `unreadable` (`harfanglab_rule_lookup_failed`). Drift writes nothing: it records no binding and adopts nothing.
- **The lookup's result.** No candidate: `missing`, or `in_sync` for a rule expected disabled or removed. Several candidates, or an incomplete lookup: `unreadable`, with the code `harfanglab_rule_duplicated` or `harfanglab_rule_lookup_failed` as `reason`. A tenant that refuses the credential or does not answer is `not_reached`, as for every platform.
- **Answer.** A JSON object, the written members under the write's names. A YARA file is expected as its dry-run body has it.
- **`hl_status` promoted by HarfangLab.** HarfangLab promotes a testing rule to stable by itself. A Sigma rule whose body sends `hl_status: testing` and that the tenant holds as `stable` MUST NOT be a difference; it is `in_sync` on that member. Every other `hl_status` held against the one sent is a difference, `stable` sent and `testing` held included. Fixtures `sigma_hl_status_promoted_to_stable` and `sigma_hl_status_demoted_to_testing` ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md), [opentide#4215](https://github.com/opentidehq/opentide/issues/4215)).
- **A rule of the other kind.** For a YARA rule, drift also reads `SigmaRule/{uuid}/` as [deploy](#a-rule-of-the-other-kind-left-on-the-tenant) does. An answer that deploy reports as the warning adds the finding note `harfanglab_rule_leftover`; every other answer adds nothing. The note never changes the rule's state, which is its YARA file's, and the read is made only for a rule drift reads.
- **Compared members.** Per kind. A member outside the kind's list never causes a difference, so a YARA file's `enabled`, which a YARA body does not send, is never compared.

  | Kind | Members compared |
  |------|------------------|
  | Sigma | `name`, `content`, `source_id`, `enabled`, `global_state`, `hl_status`, `block_on_agent`, `quarantine_on_agent`, `rule_confidence_override`, `rule_level_override` |
  | YARA | the same without `enabled` |

- **`content`.** Compared without the newlines that end it, on both sides, so a tenant that strips a final newline is not drift: that stripping was observed live on a HarfangLab 6.3.25 tenant ([opentide#4208](https://github.com/opentidehq/opentide/issues/4208)). A newline here is U+000A and nothing else: a CRLF is not normalised, so a carriage return left at the end, or inside the text, is a difference, as is any other change, a trailing space included.
- **Null and missing.** A null member and a missing one are the same. The two override members, `rule_confidence_override` and `rule_level_override`, which the body leaves out when the rule sets none, are never a difference when the body leaves them out, whatever the tenant holds. Any other member the body leaves out or sends null MUST be missing or null on the tenant. A member the body sends and the tenant does not hold is a difference. A value that is not null, a boolean, a text, or a whole number is a difference.
- **Not found (Sigma).** A `404` with a JSON `detail` is `missing`. A route `404` answers the same way, so a wrong route reads every Sigma rule `missing`. That is never in sync for a rule that deploys, or for a Sigma rule under `DISABLEMENT`, which a disable of an absent rule creates. Any other `404` is `not_reached`.
- **Confirmed** on a HarfangLab 6.3.25 tenant: the final newline is stripped from `content` for a Sigma rule and a YARA file alike, so neither is drift ([opentidehq/opentide#4600](https://github.com/opentidehq/opentide/issues/4600)).
- **Unverified.** The read member names; that a `YaraFile` holds `block_on_agent` and `quarantine_on_agent` as written and does not let `enabled` change. The `YaraFile` members are documentation-derived and unconfirmed ([#4209](https://github.com/opentidehq/opentide/issues/4209)). Also unverified: the members HarfangLab writes (`id`, `creation_date`, `last_update`, `hits`, `rule_level`), and the form of `source_id`. For the YARA lookup: that the create answer carries the file's `id`, and where; how the list pages (the Django REST framework form, `count`, `next`, `results`, is assumed) and whether it returns `content` and `source_id` for each file (an answer without them makes every lookup incomplete); what a `PUT` to a recorded id does with a body `id` that differs.

#### Write-back

A write-back toward the repository ([drift](../drift.md#toward-the-repository)) has these reverse mappings, each the inverse of the [tables above](#action-maturity-and-confidence):

| Held member | Written to | Not expressible |
|-------------|------------|-----------------|
| `content` of a YARA file | `yara.signature`, when the block sets it | a Sigma rule or a decomposed YARA rule (`compiled_from_parts`); a carriage return |
| `global_state` (`alert`, `block`, `quarantine`) | `action` (`Alert`, `Alert & Block`, `Alert, Block & Quarantine`) | `disabled`, which follows the rule's status |
| `block_on_agent`, `quarantine_on_agent` | with `global_state` only: one edit of `action`, which compiles to all three, and each flag that differs MUST equal what that action compiles to | a flag that differs alone, or a `global_state` whose action would change a flag the tenant did not change (`derived_field`) |
| `hl_status` | `maturity` (`Stable`, `Testing`, `Experimental`) | |
| `rule_confidence_override` | `confidence` (`Weak`, `Moderate`, `Strong`) | |
| `rule_level_override` | `response.alert_severity` (`Informational` … `Critical`) | |
| `enabled` | never | whether a rule is enabled follows its status |

A key the block does not set is not added. The `content` carries some settings: a Sigma document its maturity (`status`) and its level, a decomposed YARA rule's meta its confidence (`confidence`) and its level (`score`, unless `yara.meta.score` is set). Writing one of these back changes the `content` too, so writing one of these back is refused (`derived_field`): a differing `content` is itself refused (`compiled_from_parts`), so it never differs the same way.

A write-back edits the object, so its `metadata.modified` becomes the day of the fix ([drift](../drift.md#toward-the-repository)). A Sigma document and a decomposed YARA rule's meta carry `modified`, so their `content` changes with it. The round trip compares each held member with what the edited object compiles to, the bump included: a compiled member that changes only by the bump is expected, not a derived field, so a setting the `content` does not carry stays writable: `action` and `confidence` on a Sigma rule, `action` and `maturity` on a decomposed YARA rule. Reverse fixtures: [fixtures/drift/harfanglab/reverse/](../../fixtures/drift/harfanglab/reverse/) ([opentide#4243](https://github.com/opentidehq/opentide/issues/4243)).

The fixtures of this read-back are synthetic: no recorded HarfangLab answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, no query validation, external ids
- [yara-1.0](../languages/yara-1.0.md) — the YARA language, `YaraSignature`, and the HarfangLab profile
- [sigma-1.0](../languages/sigma-1.0.md) — the Sigma language and its `harfanglab` dialect, whose catalogue is [here](#sigma-catalogue)
- [deployment-state.md](../deployment-state.md) — `external_id_unused` in migration; a YARA file's id is a shard entry, a Sigma rule has none
- [rule-1.0.md](../objects/rule-1.0.md) — `response.alert_severity` feeds level and score
- [metadata.md](../metadata.md) — uuid, author, organisation, dates

## Defaults & overrides

| Field | Default |
|-------|---------|
| `maturity` | `Experimental` |
| `confidence` | `Moderate` (no `rule_confidence_override` is sent) |
| `action` | `Alert` |
| Sigma level / YARA score | from `response.alert_severity`, else medium / 50 (no `rule_level_override` is sent) |
| Sigma and YARA source id | the deprecated `source_id` setup key, else the deploy fails |
| Rule id | Sigma: `metadata.uuid`. YARA: the id the tenant gives the file |

## Examples

Sigma:

```yaml
configurations:
  harfanglab:
    enabled: true
    schema: platform::harfanglab::1.0
    status: STAGING
    maturity: Testing
    confidence: Strong
    action: Alert
    tags: [attack.execution, attack.t1059]
    sigma:
      logsource:
        category: process_creation
        product: windows
      selections:
        - name: selection
          field: Image
          value: cmd.exe
          modifiers: [endswith]
      condition: selection
      false_positives:
        - Administrative scripts
```

YARA:

```yaml
configurations:
  harfanglab:
    schema: platform::harfanglab::1.0
    action: "Alert & Block"
    yara:
      meta:
        context: [file]
        os: Windows
        arch: [x86, x64]
        classification: trojan
      imports: [pe]
      strings: |
        $a = "cmd.exe" ascii
      condition: |
        $a
```

YARA, signature form:

```yaml
configurations:
  harfanglab:
    schema: platform::harfanglab::1.0
    action: "Alert & Block"
    yara:
      signature: |
        import "pe"

        rule Loader_Stage1 {
          meta:
            context = "file,memory"
          strings:
            $cfg = { 43 46 47 21 [4-16] 00 01 }
          condition:
            pe.number_of_sections > 3 and $cfg
        }
```

Sigma with OR groups, a service, `null`, and a number list:

```yaml
configurations:
  harfanglab:
    schema: platform::harfanglab::1.0
    sigma:
      logsource:
        product: windows
        service: security
      selections:
        - name: logon
          field: EventID
          value: [4624, 4625]
        - name: account
          group: machine
          field: event_data.TargetUserName
          value: "$"
          modifiers: [endswith]
        - name: account
          group: anonymous
          field: event_data.TargetUserName
          value: ANONYMOUS LOGON
        - name: account
          group: anonymous
          field: event_data.WorkstationName
          value: null
      condition: logon and not account
```

assembles to this detection:

```yaml
detection:
    logon:
        EventID:
            - 4624
            - 4625
    account:
        -   event_data.TargetUserName|endswith: $
        -   event_data.TargetUserName: ANONYMOUS LOGON
            event_data.WorkstationName: null
    condition: logon and not account
```

YARA, decomposed form on two systems with a numeric score and no strings:

```yaml
configurations:
  harfanglab:
    schema: platform::harfanglab::1.0
    yara:
      meta:
        context: [file]
        os: [Windows, Linux]
        score: 100
      imports: [math]
      condition: |
        math.entropy(0, filesize) > 7.9
```

Fixtures: [fixtures/platforms/harfanglab-sigma.yaml](../../fixtures/platforms/harfanglab-sigma.yaml), [fixtures/platforms/harfanglab-sigma-groups.yaml](../../fixtures/platforms/harfanglab-sigma-groups.yaml), [fixtures/platforms/harfanglab-yara.yaml](../../fixtures/platforms/harfanglab-yara.yaml), [fixtures/platforms/harfanglab-yara-multi-os.yaml](../../fixtures/platforms/harfanglab-yara-multi-os.yaml), [fixtures/platforms/harfanglab-yara-signature.yaml](../../fixtures/platforms/harfanglab-yara-signature.yaml); invalid: [rule-harfanglab-sigma-and-yara.yaml](../../fixtures/invalid/rule-harfanglab-sigma-and-yara.yaml), [rule-harfanglab-yara-both-forms.yaml](../../fixtures/invalid/rule-harfanglab-yara-both-forms.yaml), [rule-harfanglab-sigma-name-length.yaml](../../fixtures/invalid/rule-harfanglab-sigma-name-length.yaml), [rule-harfanglab-sigma-group-mixed.yaml](../../fixtures/invalid/rule-harfanglab-sigma-group-mixed.yaml), [rule-harfanglab-yara-os-duplicate.yaml](../../fixtures/invalid/rule-harfanglab-yara-os-duplicate.yaml), [rule-harfanglab-yara-score-range.yaml](../../fixtures/invalid/rule-harfanglab-yara-score-range.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract from the HarfangLab configuration model and deployer. |
| 1.1 | 2026-10-16 | `rule_id_bundle` is removed. Legacy external-id keys fail `external_id_in_rule`, and migration removes them as `external_id_unused` ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Identity stays `metadata.uuid`. Schema id unchanged. |
| 1.2 | 2026-11-10 | `yara.signature`: a whole YARA text (`YaraSignature`), deployed as the YaraFile `content` verbatim, beside the decomposed form. A block is one kind: `sigma` and `yara` together fail `harfanglab_rule_kind`, replacing "deploy MUST publish `sigma`". New constraint codes and the HarfangLab YARA profile; YARA is checked offline against [yara-1.0](../languages/yara-1.0.md) ([RFC 0015](../../rfcs/0015-yara-language.md)). The YARA deployer is otherwise unchanged. Schema id unchanged. |
| 1.3 | 2026-11-10 | Clarifications from the first implementation review: the decomposed form is checked exactly as deploy assembles it, every diagnostic mapped to an authored field and none dropped; `harfanglab_yara_rule_name` also covers a derived name over 128 characters; `harfanglab_yara_context` accepts any comma-joined list of `file`, `memory`, `file.pe`, `file.elf`, `file.macho`, applies to the decomposed form, and covers a non-string `context`. Schema id unchanged. |
| 1.4 | 2026-11-10 | Query validation: `opentide validate query` checks YARA offline, `.yar`/`.yara` files included; `--live` stays `supported: false` ([validation 1.9](../validation.md#query-validation)). Schema id unchanged. |
| 1.5 | 2026-11-16 | YARA profile: `yara_x_syntax: refused` replaces dialect `libyara4`, so YARA-X-only syntax is `yara_x_only_syntax`; the YARA language is YARA-X 1.x ([yara-1.0](../languages/yara-1.0.md) 1.6, [RFC 0020](../../rfcs/0020-yara-x-reference-language.md)). `harfanglab_yara_import` follows the new module set (`crx` and `zip` known, `magic` not). `harfanglab_yara_rule_name` is unchanged. Schema id unchanged. |
| 1.6 | 2026-11-18 | A tenant takes both Sigma and YARA rules: the block's `sigma` or `yara` key selects the endpoint, and the tenant `type` setting (`Sigma` or `YARA`) is removed. Schema id unchanged. |
| 1.7 | 2026-12-13 | The write addresses, stated: both kinds are `PUT` and `DELETE` at `<endpoint><uuid>/`, and a `PUT` answered 404 is a `POST` with the uuid as `id`. A YARA file was posted with no id and could not be updated or deleted by `metadata.uuid` ([opentide#3574](https://github.com/opentidehq/opentide/issues/3574), [RFC 0024](../../rfcs/0024-drift-detection.md) §11.2). A file an earlier deploy created under an id HarfangLab chose is created again under the uuid. Schema id unchanged. |
| 1.8 | 2026-12-13 | Drift read-back: the endpoints for both kinds, the answer, the not-found signal (a route `404` reads `missing` too), and a YARA file expected as its dry-run body has it ([drift](../drift.md) 1.4). Unverified: read member names, whether `YaraFile` answers `enabled`, `block_on_agent` and `quarantine_on_agent`, server-written members, the `source_id` form. Fixtures synthetic. Schema id unchanged. |
| 1.9 | 2026-12-15 | A `DELETE` answered with a 404 whose JSON has a string `detail` is `skipped`, already gone; any other 404 fails the rule. HarfangLab failed the rule on every redeploy of a deletion already applied ([opentide#3844](https://github.com/opentidehq/opentide/pull/3844)). Schema id unchanged. |
| 1.10 | 2026-12-19 | Sigma is checked offline ([RFC 0036](../../rfcs/0036-sigma-language.md), [sigma-1.0](../languages/sigma-1.0.md)): the answers to the Sigma questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68) (Sigma 2.1.0; [21 modifiers](#modifiers), a spec modifier outside them a warning; 55 (product, category) pairs and 740 field entries in the [catalogue](#sigma-catalogue); a selection is one AND map, entries with the same `name` merge, and a repeated field with the same modifiers is `sigma_duplicate_key`), [the assembled document](#the-assembled-document), and [where each diagnostic is reported](#where-a-diagnostic-is-reported). The "Sigma: not checked" row of the validation table is replaced. The YARA questions of #68 stay as 1.2 to 1.5 answered them. Schema id unchanged. |
| 1.11 | 2026-12-21 | Pull-request staging: no lookup, the rule id is `metadata.uuid`; a pull or merge request run records it in the inflight id record, and `retire-staging` deletes a closed change's rule (`DELETE <endpoint><uuid>/`, not-found counted as deleted) only when the rule read back carries the tenant's `source_id`; otherwise it is kept and reported (`staging_retire_failed`). ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)). The record is kept for a `PREVIEW`-only tenant's address always, and for a tenant that accepts `RELEASE` only for an address production does not deploy there; retire deletes a binding with no open and no merged holder whether or not the default branch holds the rule, after the ownership check and never when a shard or another record binds it. Schema id unchanged. Retire never deletes an address the fetched default-branch tip would deploy on a tenant that accepts `RELEASE`; a failed ownership check, a shard or other record binding the address, or that guard leaves the rule, removes the binding, and logs `staging_retired` as left (`staging_retire_failed` stays for a refused delete or an unreadable answer); limitation: unmerged content on a both-strategies tenant is overwritten at the rule's next production deploy. |
| 1.12 | 2026-12-22 | Sigma: what the tenant refuses is an error ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)). `sigma_modifier_unsupported` is an error, not a warning; a `count()` aggregation is the error `sigma_aggregation`, the other aggregations stay warnings. A tenant refusal was observed for `re\|i` ([opentidehq/opentide#4203](https://github.com/opentidehq/opentide/issues/4203)); the other nine are refused because HarfangLab's list is closed, not observed one by one, so a tenant that accepts one of them is a known risk. The [catalogue](#sigma-catalogue) follows HarfangLab 6.3 as far as it is known: 64 pairs (9 new categories, `windows` `filesystem_event` among them, undocumented but used by HarfangLab's stock rules), 745 field entries, and 5 field families by prefix (`Process`, `ProcessParent`, `ProcessGrandparent`, `Session`, `Agent`) ([opentidehq/opentide#4198](https://github.com/opentidehq/opentide/issues/4198)). The list of [modifiers](#modifiers) gains HarfangLab's own `version` (22; [opentidehq/opentide#4201](https://github.com/opentidehq/opentide/issues/4201)). [language-sigma](../languages/sigma-1.0.md) 1.3. Schema id unchanged. |
| 1.13 | 2026-12-22 | Request bodies, aligned with HarfangLab 6.3 ([epic opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)): no `overwrite` in any body ([#4192](https://github.com/opentidehq/opentide/issues/4192)); a YARA file sends `block_on_agent` and `quarantine_on_agent` from `action`, and `DISABLEMENT` disables both kinds with both flags off, where a YARA file kept its `action` ([#4195](https://github.com/opentidehq/opentide/issues/4195)); `rule_confidence_override` and `rule_level_override` only when the author sets them ([#4210](https://github.com/opentidehq/opentide/issues/4210)); the Sigma document carries `references`, `date`, and `modified` ([#4218](https://github.com/opentidehq/opentide/issues/4218)). The write's answer: deployed only when its first `status` entry, or the rule echoed back, says stored ([#4193](https://github.com/opentidehq/opentide/issues/4193)). Write-back: `global_state` (with the flags that follow it), `hl_status`, `rule_confidence_override` and `rule_level_override` map back to `action`, `maturity`, `confidence` and `response.alert_severity`, except a setting the `content` carries, which is refused (`derived_field`), with reverse fixtures ([#4243](https://github.com/opentidehq/opentide/issues/4243)). Schema id unchanged. |
| 1.14 | 2026-12-22 | HarfangLab 6.3 rule block corrections ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md), epic [opentide#4227](https://github.com/opentidehq/opentide/issues/4227)). Sigma: OR groups, an optional `group` on selections (`harfanglab_sigma_group_mixed`), with deploy now refusing `sigma_duplicate_key`, which it deployed before by keeping the last entry ([opentide#4204](https://github.com/opentidehq/opentide/issues/4204)); `logsource.service`, with `category` optional beside it, four named [services](#services) (their spellings unverified), and `event_data.` and `user_data.` fields ([opentide#4205](https://github.com/opentidehq/opentide/issues/4205)); an empty `group` or `service` is `harfanglab_sigma_empty`; a Sigma rule name of at most 100 characters (`harfanglab_sigma_name`, [opentide#4219](https://github.com/opentidehq/opentide/issues/4219)); a selection `value` takes `null` and lists of strings, numbers, and `null`, and a decimal in a comparison is [sigma-1.0](../languages/sigma-1.0.md)'s `sigma_comparison_decimal` ([opentide#4220](https://github.com/opentidehq/opentide/issues/4220)). A text correction: a list `value` no longer names booleans, which earlier versions listed and the opentide model never took. YARA: decomposed YARA takes several `os` (`harfanglab_yara_os`; the comma-joined meta line unverified), an integer `score` from 0 to 100 (`harfanglab_yara_score`), and no `strings` ([opentide#4222](https://github.com/opentidehq/opentide/issues/4222)). The advisory `harfanglab_block_not_stable`, and drift no longer reports a rule HarfangLab promoted from testing to stable ([opentide#4215](https://github.com/opentidehq/opentide/issues/4215)). New refusals: a Sigma rule name over 100 characters, which the tenant refused already; a duplicate key at deploy, which `validate` already refused; an empty `group` or `service`. Schema id unchanged. |
| 1.15 | 2026-12-22 | [Doctor](#doctor): `opentide doctor --live` reads one Sigma rule for `connectivity`; `tenant_setup` reads one YARA file first (refused: the warning `harfanglab_yara_unreadable`), then each endpoint's `OPTIONS` answer, Sigma rules first, never a write (no `POST` action, or another status than `5xx` or `401`: the warning `harfanglab_write_unconfirmed`; `5xx` or `401`: the check fails) ([opentidehq/opentide#4217](https://github.com/opentidehq/opentide/issues/4217)). Schema id unchanged. |
| 1.16 | 2026-12-22 | [RFC 0042](../../rfcs/0042-harfanglab-sources-and-yara-ids.md) (draft; [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)). Tenant setup: `sigma_source_id` and `yara_source_id`, one kind's source id never sent with the other ([opentide#4207](https://github.com/opentidehq/opentide/issues/4207)); `source_id` is deprecated (`harfanglab_source_id_deprecated`). **Breaking:** a kind with no source fails `compile_missing_field` (a `DELETION` never does). Drift compares each kind's own members (a YARA file's `enabled` never), and `content` without its final newlines; only the two overrides may be left out of a body without counting (a newline is U+000A; the stripping observed live, [opentide#4208](https://github.com/opentidehq/opentide/issues/4208); what rests on a `YaraFile`'s members is documentation-derived and unconfirmed). Schema id unchanged. |
| 1.17 | 2026-12-22 | Sigma: a misused [`version`](#modifiers) is a warning ([opentidehq/opentide#4303](https://github.com/opentidehq/opentide/issues/4303), [language-sigma](../languages/sigma-1.0.md) 1.5), an unquoted number beside it included (`3.10` reads as `3.1`). Unverified: whether the tenant takes a version with a suffix (`3.2.1-rc1`), which warns. Schema id unchanged. |
| 1.18 | 2026-12-22 | [RFC 0042](../../rfcs/0042-harfanglab-sources-and-yara-ids.md) (draft; [opentidehq/opentide#4194](https://github.com/opentidehq/opentide/issues/4194)). A YARA file adopts ([RFC 0041](../../rfcs/0041-pull-request-staging.md)): marker meta `id` = uuid in `content`, a complete unfiltered list counting only the tenant's YARA source, its id from the create answer in deployment state; a recorded id answered 404 is row 3b only when no source lists it, and only a deploy strategy creates; a create with no id fails; `DISABLEMENT` updates and never creates; a tenant with no YARA source sends no `DELETE` and keeps the binding; pull-request runs record the tenant's id and `retire-staging` deletes by it; drift reads by the binding or the lookup and writes nothing. Schema id unchanged. |
| 1.19 | 2026-12-22 | [The write's answer](#the-writes-answer): any top-level `status` decides, a choice unconfirmed on a tenant; the quoted entry is masked and cut to 2,000 characters ([opentidehq/opentide#4296](https://github.com/opentidehq/opentide/pull/4296)). |
| 1.20 | 2026-12-22 | [A rule of the other kind left on the tenant](#a-rule-of-the-other-kind-left-on-the-tenant) ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224)): after a YARA write, deploy reads `SigmaRule/{uuid}/` once; the tenant's own Sigma rule is the warning `harfanglab_rule_leftover`, another source's an information note, any other answer nothing; never a failure, a delete or a state change; drift adds the note. The advisory `harfanglab_rule_name_duplicate`: two rules of one kind with one `name`. A YARA file left by a Sigma rule is not specified yet. Fixtures `fixtures/platforms/harfanglab/leftover.json`, `fixtures/cross-object/harfanglab-name-duplicate/`. Schema id unchanged. |
| 1.21 | 2026-12-22 | `harfanglab_yara_os` covers every `meta.os` value ([opentidehq/opentide#4372](https://github.com/opentidehq/opentide/issues/4372)): a value that is not `Windows`, `MacOS`, or `Linux` (case-sensitive), alone or in a list, is refused, as an empty or repeated list already was. Before, `os: Plan9`, `os: ''` and `os: [Windows, Plan9]` deployed as written and left `file` in `context` unrewritten, and `os: 'Windows,Linux'` deployed `os = "Windows,Linux"` with `context = "file"`. A value with a comma is refused with a message that says to write a list. New fixture `fixtures/invalid/rule-harfanglab-yara-os-unknown.yaml` ([validation](../validation.md) 1.44). New refusals: an `os` value outside the three. Schema id unchanged. |
| 1.22 | 2026-12-22 | [Tenant setup](#tenant-setup): validation reports, as the error `missing_field`, a tenant that sets no source ([opentidehq/opentide#4258](https://github.com/opentidehq/opentide/pull/4258)) and a tenant with no source of a kind that a rule of the workspace deploys, `DELETION` and `INERT` aside ([opentidehq/opentide#4371](https://github.com/opentidehq/opentide/issues/4371)), so a pull request's checks fail what the deploy's compile would ([validation](../validation.md#platform-setup) 1.45). Schema id unchanged. |
| 1.23 | 2026-12-22 | [A rule of the other kind left on the tenant](#a-rule-of-the-other-kind-left-on-the-tenant) ([opentidehq/opentide#4369](https://github.com/opentidehq/opentide/issues/4369)): after a Sigma write, a YARA file of the run's complete listing that carries the rule's marker is `harfanglab_rule_leftover`, a warning in the tenant's YARA source and an information note in another; with no complete listing there is no check, and the check never lists. Additive. |
| 1.24 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) for YARA files ([opentidehq/opentide#4423](https://github.com/opentidehq/opentide/issues/4423)): the recorded id is used exactly, never trimmed, and one that is not a path segment is `staging_retire_failed` with nothing sent; a `200` must be that file (`id` equal to the recorded value, string `content`, a `source_id`), else `staging_retire_failed` with the entry kept; a YARA file must carry the marker (a signature without one is left; `displaced` skips it); the release guard keeps a YARA file whose rule the tip deploys to the tenant, and a YARA `duplicates` entry while no shard binds the rule there; a stored YARA id folds into the shard, never into `duplicates` ([opentidehq/opentide#4399](https://github.com/opentidehq/opentide/issues/4399)). |
| 1.25 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4423](https://github.com/opentidehq/opentide/issues/4423)): a uuid-valued entry (a record from before YARA ids were stored) whose `SigmaRule/` and `YaraFile/` reads both answer not found counts as deleted only when the complete YARA listing holds no file carrying the rule's marker in the YARA source (a tenant with no YARA source needs no listing); a listing that cannot be read is `staging_retire_failed` with the entry kept. The release guard: the tip deploys a copy only when its `harfanglab` block has the copy's kind; a kind mismatch is retired after the ownership check. |
| 1.26 | 2026-12-23 | The [YARA profile](#yara-profile) answers the three YARA questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68) in one table, from HarfangLab's 6.3.25 documentation as opentide implements it: agents run YARA 4.5, 4.3, or 4.2, with the warning `yara_engine_version` for what is newer than 4.2 ([opentidehq/opentide#4214](https://github.com/opentidehq/opentide/issues/4214)); eight confirmed modules, `dotnet`, `string`, and `macho` new ([opentidehq/opentide#4221](https://github.com/opentidehq/opentide/issues/4221)); `pe.is_signed` and nine members of `pe.signatures[i]` refused ([opentidehq/opentide#4213](https://github.com/opentidehq/opentide/issues/4213)); `strings` left out, never empty. `filepath` is defined ([opentidehq/opentide#4212](https://github.com/opentidehq/opentide/issues/4212)), and `process`, `thread`, and `file.pdf` are known `context` values ([opentidehq/opentide#4211](https://github.com/opentidehq/opentide/issues/4211)) ([yara-1.0](../languages/yara-1.0.md) 1.7). Text corrections: the spec said HarfangLab documents neither its YARA engine nor its Sigma; both are in documentation that is not public. A Sigma field or category outside the catalogue stays a warning because the catalogue is incomplete, not because the tenant takes it. [sigma-1.0](../languages/sigma-1.0.md) 1.6 is normative ([RFC 0036](../../rfcs/0036-sigma-language.md) accepted). Schema id unchanged. |
| 1.27 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4423](https://github.com/opentidehq/opentide/issues/4423), #4445): a uuid-valued entry whose two reads answer not found, on a tenant that accepts `RELEASE` where the tip deploys the rule as YARA, and whose listing finds a file carrying the rule's marker, finds production's own copy: the entry is left ("production deploys it") and removed from the record with nothing deleted, as the release guard reads a copy of the tip's kind, instead of failing `staging_retire_failed` on every run. Any other marked file still fails and keeps the entry. |
| 1.28 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4445](https://github.com/opentidehq/opentide/issues/4445)): the release guard for YARA files applies at a uuid address too. A `YaraFile/<uuid>/` that answers `200` with the marker, on a `RELEASE` tenant where the tip deploys the rule as YARA, is production's file: left, never deleted, and the entry removed from the record, as in 1.27. A uuid-valued entry whose complete listing holds two or more files carrying the rule's marker is `staging_retire_failed` with the entry kept, since at most one is production's. |
| 1.29 | 2026-12-23 | [Exclusions](#exclusions): inline in the Sigma document; a YARA file takes none ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.30 | 2026-12-23 | [The assembled document](#the-assembled-document) says what deploy does with a date in a selection's `value`: it is written as a quoted string, so it is not the `sigma_attribute_type` of [sigma-1.0](../languages/sigma-1.0.md) 1.8. No behaviour changes. |
| 1.31 | 2026-12-23 | Erratum, [YARA files](#yara-files) "Id" ([opentidehq/opentide#4595](https://github.com/opentidehq/opentide/issues/4595)): a create's id is `status[0].id`, the entry that decides the write; an update's, and a rule's read back, is the top-level `id`. 1.18 said "the `id` the create answer gives", which an implementation read at the top level, where a HarfangLab 6.3.25 create has none, so every first deploy of a YARA rule failed with the file on the tenant. [The write's answer](#the-writes-answer) records the answer forms seen on that tenant: a refusal is HTTP `400`, `{"content": …}` or `{"<member>": […]}`, and its message is the rule's reason. Schema id unchanged. |
| 1.32 | 2026-12-23 | [Services](#services) and [event data fields](#event-data-fields) from a HarfangLab 6.3.25 tenant ([opentide#4205](https://github.com/opentidehq/opentide/issues/4205)): the eight services of the 6.3 documentation, all of `product: windows` (`application`, `security`, `system`, `powershell`, `powershell-classic`, `defender`, `terminalservices-remoteconnectionmanager`, `terminalservices-localsessionmanager`), where 1.14 listed four in the taxonomy's spelling; `windefend`, which the tenant refuses, is gone. A service outside the list is the error `sigma_unknown_logsource`, and `auditd` and `sysmon`, which the tenant's API lists and the documentation does not, its warning. A service with no category has the [`eventlog` family](#the-eventlog-family) (86 recorded fields and `EventID`; the seven the tenant refuses on `eventlog` leave its row), and another field is the error `sigma_unknown_field`. `event_data.` and `user_data.` members are fields under a service or `eventlog` only, and the error `sigma_unknown_field` elsewhere. Schema id unchanged. |
| 1.33 | 2026-12-23 | Tenant recordings ([opentidehq/opentide#4600](https://github.com/opentidehq/opentide/issues/4600), HarfangLab 6.3.25). `harfanglab_yara_os`: a `meta.os` value that joins systems with commas and no blanks names those systems (`os: 'Windows,Linux'` is `os: [Windows, Linux]`), as the tenant reads it and as 51 of its stock files write it; 1.21 refused it. Each joined system is checked as a value of its own, and a blank beside a comma stays refused. Fixture `fixtures/invalid/rule-harfanglab-yara-os-unknown.yaml` now joins `Windows,Plan9`. The [YARA profile](#yara-profile) cites the tenant's refusal of `with`; `yara_x_syntax` stays `refused`. [Drift read-back](#drift-read-back): the stripped final newline of `content` is confirmed for a YARA file too; no drift rule changes. No new refusals. Schema id unchanged. |
| 1.34 | 2026-12-23 | Sigma [modifiers](#modifiers): what a 6.3.25 tenant was recorded refusing ([opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196), [language-sigma](../languages/sigma-1.0.md) 1.12). `exists`, `cased`, `windash`, `wide`, `utf16`, and `expand`, which HarfangLab's documentation lists, are refused as unknown, so each is the error `sigma_modifier_unsupported` and the dialect accepts 16 modifiers, not 22. `version` alone is the error `sigma_modifier_combination`; `gte\|version` is accepted, and the other misuses of `version` stay warnings. The recording also confirms `neq`, `re\|i`, `re\|m`, `re\|s`, `minute`, and `hour` are refused. Schema id unchanged. |
| 1.35 | 2026-12-23 | The [Sigma catalogue](#sigma-catalogue) is what a HarfangLab 6.3.25 tenant's compiler accepts, recorded by dry-run compiles of 898 candidate names: 93 (product, category) pairs, 11,127 field entries, and 16 [field families](#field-families) whose members are listed. The 11 ETW Threat Intelligence categories are added ([opentidehq/opentide#4197](https://github.com/opentidehq/opentide/issues/4197)), with the fields of every category, the 7 categories 1.12 added among them; `eventlog` takes [the eventlog family](#the-eventlog-family). The 5 families by prefix are replaced by `agent`, `session`, and a process family per product, attached to the categories the tenant gives them; eight Windows categories take no process family, and a name that only starts like a member is not a field ([opentidehq/opentide#4198](https://github.com/opentidehq/opentide/issues/4198)). The seven `eventlog` fields the tenant refuses are not fields of the category ([opentidehq/opentide#4199](https://github.com/opentidehq/opentide/issues/4199)). The categories HarfangLab's documentation does not list but its stock rules or its API's list of log sources name are added and marked: `filesystem_*`, `file_event`, `named_pipe`, `network_event`, and `ps_script` on Windows, `file_create`, `file_event`, and `filesystem_create` on macOS, `auth_event` on Linux ([opentidehq/opentide#4200](https://github.com/opentidehq/opentide/issues/4200)). Every category lists its fields, so every category is checked. An unknown field or category stays a warning. Schema id unchanged. |
