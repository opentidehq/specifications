---
spec: platform-harfanglab
version: "1.13"
schema_id: platform::harfanglab::1.0
status: normative
supersedes: null
---

# HarfangLab (`platform::harfanglab::1.0`)

## Summary

`configurations.harfanglab` is a HarfangLab detection rule of one kind: a Sigma behavioural rule **or** a YARA scan rule, never both. There is no query validator. The HarfangLab rule id is the Tide rule's `metadata.uuid` for both kinds.

A YARA block is written either as a whole YARA text (`yara.signature`, a [`YaraSignature`](../languages/yara-1.0.md#yarasignature)) or in the decomposed form (`meta`, `strings`, `condition`, `imports`) that deploy assembles into one rule. Both are checked offline against the [YARA language](../languages/yara-1.0.md) under the [HarfangLab profile](#yara-profile).

A Sigma block is checked offline against the [Sigma language](../languages/sigma-1.0.md) under its `harfanglab` dialect: Sigma specification 2.1.0, HarfangLab's [21 modifiers](#modifiers), and its closed [catalogue](#sigma-catalogue) of products, categories, and fields. Departures from the vendor's catalogue are warnings, because HarfangLab publishes no parser ([RFC 0036](../../rfcs/0036-sigma-language.md)).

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
- A modifier the Sigma specification has and the [list of 21](#modifiers) lacks MUST be a warning (`sigma_modifier_unsupported`), not an error. A `product`, `category`, or field outside the [catalogue](#sigma-catalogue) MUST be a warning, not an error.
- `yara.signature`, and the rule the decomposed form assembles, MUST be checked against the [YARA language](../languages/yara-1.0.md) under the [HarfangLab profile](#yara-profile). Its errors fail static validation; its warnings do not.
- `action` SHOULD be `Alert`, `Alert & Block`, or `Alert, Block & Quarantine`. Any other string deploys as `alert`.
- `maturity` SHOULD be `Stable`, `Testing`, or `Experimental`. Any other string deploys as `experimental`.
- `confidence` SHOULD be `Weak`, `Moderate`, or `Strong`. Any other string deploys as `moderate`.
- Legacy external-id keys are invalid. `rule_id_bundle`, `rule_id`, and `rule_id::<tenant>` fail `external_id_in_rule`. Migration removes them as `external_id_unused`; HarfangLab continues to address Sigma and YARA rules by `metadata.uuid`.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `maturity` | string | optional | `Experimental` | Rule maturity. Mapped to HarfangLab `hl_status`. |
| `confidence` | string | optional | `Moderate` | Analyst confidence. Mapped to `rule_confidence_override`. |
| `action` | string | optional | `Alert` | What the agent does on a match. Mapped to `global_state`. |
| `tags` | list[string] | optional | null | Sigma tags, and the YARA `tags` meta line of the decomposed form. |
| `sigma` | [HarfangLabSigma](#sigma-harfanglabsigma) | optional | null | Behavioural rule. Not with `yara`. |
| `yara` | [HarfangLabYara](#yara-harfanglabyara) | optional | null | File or memory scan rule. Not with `sigma`. |

### Action, maturity, and confidence

| `action` | `global_state` | Agent |
|----------|----------------|-------|
| `Alert` | `alert` | alert only |
| `Alert & Block` | `block` | block, when the rule is stable |
| `Alert, Block & Quarantine` | `quarantine` | quarantine, when the rule is stable |
| any other | `alert` | alert only |

HarfangLab blocks or quarantines only with a stable rule (`hl_status: stable`): a testing or experimental rule only alerts, whatever its `global_state`. `maturity` defaults to `Experimental`, so a blocking `action` without `maturity: Stable` is the [advisory](#advisories) `harfanglab_block_not_stable`.

On a Sigma deploy, `DISABLEMENT` forces `global_state` to `disabled` and sets the rule disabled, regardless of `action`. A YARA deploy does not consult the status strategy when it builds `global_state`; the action table above still applies.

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
| `logsource.service` | string | optional | Sigma logsource service: a Windows event log channel (`security`, `system`). Not empty (`harfanglab_sigma_empty`). Checked against the [services](#services) list, a warning when outside it. |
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

A `sigma` object is Sigma ([sigma-1.0](../languages/sigma-1.0.md)), checked offline under that language's **`harfanglab` dialect**. This section answers the Sigma questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68). HarfangLab publishes no Sigma reference and no parser: its engine runs server-side, and the facts below are the ones its console documents, as [opentidehq/coretide](https://github.com/opentidehq/coretide) transcribed them (`Framework/Meta Schemas/Sub Schemas/MDR Systems Deployment/HarfangLab.yaml`, EUPL-1.2). Where a fact is the vendor's and not the Sigma specification's, a departure from it is a **warning**, never an error ([RFC 0036](../../rfcs/0036-sigma-language.md)).

| Question of #68 | Answer |
|-----------------|--------|
| The Sigma version `condition` follows | **Sigma specification 2.1.0** (2025-08-02, public domain): the [condition grammar](../languages/sigma-1.0.md#condition-grammar) with `or`, `and`, `not`, `1 of`, `all of`, `them`, and parentheses. Sigma 1 aggregation (`selection \| count() > 5`, `near`) was removed in 2.0; whether HarfangLab accepts it is not published, so it is the warning `sigma_aggregation`. |
| The modifiers, and whether the list is closed | The [21 modifiers](#modifiers) below. The list is closed for warnings, not for errors: a modifier the Sigma specification has and the list lacks is the warning `sigma_modifier_unsupported`; a word in neither is the error `sigma_unknown_modifier`. |
| The `logsource` pairs and the fields per category | Not free. A `product` (`windows`, `linux`, `macos`) is required, with a `category`, a [`service`](#services), or both; a category belongs to a product, and each (product, category) pair has its own fields: 55 pairs and 740 field entries, in the [catalogue](#sigma-catalogue). A value outside it is a warning (`sigma_unknown_logsource`, `sigma_unknown_field`). |
| Whether a selection is one AND map | **A map, or a list of maps.** A map's fields must all match. A list of maps (an OR of groups) is written with `group` on the entries of one `name`: 755 of the 2,521 Sigma rules HarfangLab ships use one ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md)). There are no keyword selections. |

#### The assembled document

Deploy builds one Sigma document from the block, and the language server checks that document, not the block's keys:

| Document key | From |
|--------------|------|
| `title`, `id`, `author` | The rule's `name`, `metadata.uuid`, and `metadata.author` |
| `level` | `response.alert_severity`, as the [level table](#action-maturity-and-confidence) maps it |
| `tags`, `falsepositives` | `tags`, and `sigma.false_positives` |
| `logsource` | `sigma.logsource.product`, `sigma.logsource.category`, and `sigma.logsource.service`, each when set |
| `detection.<name>` | The selection `name`: the entries of `selections` with that name merged into one map, or, when they carry `group`, a list of maps, one per group |
| `detection.condition` | `sigma.condition` |

An entry of `selections` becomes the map entry `field|modifier|modifier: value`, with the modifiers in the order written. Entries with the same `name` and no `group` are merged, in order, into one map: that is how a selection tests several fields. Entries with the same `name` and a `group` become a list of maps, one per group in the order each group first appears, each holding its entries in order; the group names themselves are not written. A `null` value is written `null`; in a list, numbers and `null` are written unquoted and strings quoted. The same field with the same modifiers twice in one name and group is `sigma_duplicate_key`, an error, and deploy refuses to compile it: the merged map would hold the key once and lose a test, and a YAML reader that keeps the last of a repeated key, as PyYAML does, would keep only that one. The same field with different modifiers is two keys. A `value` that is a list is a Sigma value list: an OR of its items, or an AND with the `all` modifier.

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

HarfangLab's 21 modifiers, in the order its documentation lists them:

`all`, `base64`, `base64offset`, `cased`, `cidr`, `contains`, `endswith`, `exists`, `expand`, `fieldref`, `gt`, `gte`, `lt`, `lte`, `re`, `startswith`, `utf16`, `utf16le`, `utf16be`, `wide`, `windash`.

The Sigma specification 2.1.0 has ten modifiers outside the list; each is `sigma_modifier_unsupported` under this dialect: `neq`, the regular-expression flags `i`, `m`, and `s` (and pySigma's long names `ignorecase`, `multiline`, `dotall`), and the time modifiers `minute`, `hour`, `day`, `week`, `month`, and `year`.

The modifiers a selection takes, and what they do, are the specification's ([sigma-1.0](../languages/sigma-1.0.md#value-modifiers)); the modifier checks apply as written there, so `re` and `cidr` stay first.

### Sigma catalogue

The pairs and fields of the `harfanglab` dialect. A field name is matched exactly, case included (`Imphash` is a field and `imphash` is not). The tables hold the names only: the field descriptions that HarfangLab's console shows are in opentide's catalogue (`data/catalogs/sigma/harfanglab.toml`, with the EUPL-1.2 notice of its source) and serve hover and completion; they are not copied here. A category's fields are the fields of its pair alone: a name valid for `file_create` is not valid for `file_write` unless that row lists it. The catalogue is a transcription of HarfangLab's documentation as of opentidehq/coretide commit `dd66cb3` (2026-09-09), and a field HarfangLab adds later is a warning here until the catalogue follows.

There are 3 products.

#### Services

HarfangLab's 6.3 documentation lists eight Windows event log services for `logsource.service`, and a HarfangLab 6.3.25 tenant accepts them. Four of them, security, system, PowerShell, and Defender, are named in the evidence; the spellings below are the Sigma taxonomy's for those services, chosen by opentide, not transcribed from HarfangLab. **Unverified:** that HarfangLab spells PowerShell `powershell` and Defender `windefend`. A `service` outside this list is the warning `sigma_unknown_logsource`, never an error, until the other four are transcribed ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md), unresolved question 1):

`security`, `system`, `powershell`, `windefend`.

With a `service` and no `category`, no (product, category) pair applies, and fields are not checked against the catalogue.

#### Event data fields

A field that starts with `event_data.` or `user_data.` (`event_data.TargetUserName`) is a Windows event log member, accepted under every pair and with every service, and never `sigma_unknown_field`.

#### Windows (`product: windows`)

37 categories.

| Category | Fields |
|----------|--------|
| `process_creation` | `CommandLine`, `Company`, `CurrentDirectory`, `Description`, `GrandparentImage`, `GrandparentIntegrityLevel`, `GrandparentCommandLine`, `Image`, `ImageDriveType`, `Imphash`, `IntegrityLevel`, `InternalName`, `FileVersion`, `LegalCopyright`, `LogonId`, `md5`, `OriginalFileName`, `ParentImage`, `ParentCommandLine`, `ParentIntegrityLevel`, `Product`, `ProductVersion`, `sha1`, `sha256`, `User`, `UserSID`, `Signed`, `Signature`, `SignatureStatus`, `Ancestors`, `StackTrace`, `MinimalStackTrace`, `LnkLinked`, `LnkPath`, `LnkDriveType`, `IsFileObjectTransacted`, `AuthentihashSha1`, `AuthentihashSha256` |
| `network_connection` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User`, `ConnectionGuid` |
| `network_dpi` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User`, `ConnectionGuid`, `IncomingApplicationProtocol`, `OutgoingApplicationProtocol`, `OutgoingTlsVersion`, `OutgoingTlsSni`, `OutgoingTlsAlpn`, `OutgoingTlsJa3`, `OutgoingTlsJa3n`, `OutgoingTlsJa4`, `IncomingTlsVersion`, `IncomingTlsAlpn`, `IncomingTlsJa3s`, `IncomingTlsCertificateThumbprintSha1`, `IncomingTlsCertificateThumbprintSha256`, `IncomingTlsCertificateDisplayName`, `IncomingTlsCertificateIssuerName`, `OutgoingHttpRequestVersion`, `OutgoingHttpRequestContentType`, `OutgoingHttpRequestContentLength`, `OutgoingHttpRequestMethod`, `OutgoingHttpRequestPath`, `OutgoingHttpRequestUserAgent`, `OutgoingHttpRequestHost`, `OutgoingHttpRequestReferer`, `OutgoingHttpRequestCookies`, `IncomingHttpResponseVersion`, `IncomingHttpResponseContentType`, `IncomingHttpResponseContentLength`, `IncomingHttpResponseCode`, `IncomingHttpResponseLastModified`, `IncomingHttpResponseServer`, `OutgoingSshProtoVersion`, `OutgoingSshSoftwareVersion`, `OutgoingSshBannerComments`, `IncomingSshProtoVersion`, `IncomingSshSoftwareVersion`, `IncomingSshBannerComments`, `IncomingSshServerPubkeyAndCertAlgo`, `IncomingSshServerFingerprint` |
| `network_close` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User`, `ConnectionGuid`, `ConnectionSuccessful`, `IncomingBytesCount`, `OutgoingBytesCount`, `IncomingApplicationProtocol`, `OutgoingApplicationProtocol` |
| `driver_load` | `ImageLoaded`, `Signed`, `Signature`, `SignatureStatus`, `DriverMd5`, `DriverSha1`, `DriverSha256`, `Company`, `Description`, `FileVersion`, `InternalName`, `LegalCopyright`, `OriginalFileName`, `Product`, `ProductVersion`, `AuthentihashSha1`, `AuthentihashSha256` |
| `library_event` | `Company`, `Description`, `FileVersion`, `InternalName`, `Image`, `ImageLoaded`, `ImageLoadedDriveType`, `LegalCopyright`, `OriginalFileName`, `Product`, `ProductVersion`, `Signed`, `Signature`, `SignatureStatus`, `StackTrace`, `MinimalStackTrace`, `AppDomainID`, `AssemblyFlags`, `AssemblyFlagsStr`, `FullyQualifiedAssemblyName`, `AssemblyName`, `AssemblyVersion`, `AssemblyCulture`, `AssemblyToken`, `ModuleFlags`, `ModuleFlagsStr`, `ModuleILPath`, `ModuleNativePath`, `ManagedPdbBuildPath`, `NativePdbBuildPath`, `LibraryType`, `AuthentihashSha1`, `AuthentihashSha256` |
| `remote_thread` | `NewThreadId`, `SourceProcessId`, `SourceImage`, `StartAddress`, `StartModule`, `StartFunction`, `TargetProcessId`, `StackTrace`, `MinimalStackTrace` |
| `injected_thread` | `TargetProcessId`, `TargetImage`, `SourceProcessId`, `SourceImage`, `NewThreadId`, `StartAddress`, `RegionBaseAddress`, `RegionSize`, `RegionStateHex`, `RegionState`, `RegionProtectionHex`, `RegionProtection`, `RegionTypeHex`, `RegionType`, `RegionAllocationBase`, `RegionAllocationProtectionHex`, `RegionAllocationProtection`, `RegionAllocationSize`, `RegionMappedFile`, `RegionDump`, `ThreadDump`, `StackTrace`, `MinimalStackTrace`, `IsRemoteThread` |
| `raw_device_access` | `Image`, `Device`, `DesiredAccess`, `DesiredAccessStr`, `StackTrace`, `MinimalStackTrace` |
| `process_access` | `CallTrace`, `StackTrace`, `MinimalStackTrace`, `GrantedAccess`, `GrantedAccessStr`, `SourceImage`, `TargetImage`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessPETimestamp`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSize`, `TargetProcessUser`, `TargetProcessUserSID` |
| `process_duplicate_handle` | `CallerImage`, `CallerProcessId`, `SourceImage`, `SourceProcessId`, `DestinationImage`, `DestinationProcessId`, `TargetImage`, `TargetProcessId`, `GrantedAccess`, `GrantedAccessStr`, `CallTrace`, `StackTrace`, `MinimalStackTrace`, `CallerIsDestination` |
| `process_tampered` | `Image`, `Type` |
| `etwti_ntallocatevirtualmemory` | `ProcessId`, `ThreadId`, `Image`, `TargetProcessId`, `TargetImage`, `BaseAddress`, `RegionSize`, `AllocationType`, `AllocationTypeStr`, `ProtectionMask`, `ProtectionMaskStr`, `IsRemote` |
| `registry_event` | `EventType`, `Image`, `TargetObject`, `Details`, `PreviousDetails`, `DetailsAdded`, `DetailsRemoved`, `IsPreviousDetailsSet`, `ValueType`, `NewName`, `HivePath`, `StackTrace`, `MinimalStackTrace` |
| `named_pipe_creation` | `PipeName`, `NamedPipeType`, `InboundQuota`, `OutboundQuota`, `MaximumInstances`, `DesiredAccess`, `Kind`, `StackTrace`, `MinimalStackTrace` |
| `named_pipe_connection` | `PipeName`, `Kind`, `StackTrace`, `MinimalStackTrace`, `TargetProcessCommandLine`, `TargetProcessCompany`, `TargetProcessCurrentDirectory`, `TargetProcessDescription`, `TargetProcessFileVersion`, `TargetProcessGrandparentCommandLine`, `TargetProcessGrandparentImage`, `TargetProcessGrandparentIntegrityLevel`, `TargetProcessImage`, `TargetProcessImphash`, `TargetProcessIntegrityLevel`, `TargetProcessInternalName`, `TargetProcessLegalCopyright`, `TargetProcessLogonId`, `TargetProcessMd5`, `TargetProcessName`, `TargetProcessOriginalFileName`, `TargetProcessParentCommandLine`, `TargetProcessParentImage`, `TargetProcessParentIntegrityLevel`, `TargetProcessPETimestamp`, `TargetProcessProduct`, `TargetProcessProductVersion`, `TargetProcessSha1`, `TargetProcessSha256`, `TargetProcessSignature`, `TargetProcessSignatureStatus`, `TargetProcessSigned`, `TargetProcessSignatureRootDisplayName`, `TargetProcessSignatureRootIssuerName`, `TargetProcessSignatureRootSerialNumber`, `TargetProcessSignatureRootThumbprint`, `TargetProcessSignatureSignerDisplayName`, `TargetProcessSignatureSignerIssuerName`, `TargetProcessSignatureSignerSerialNumber`, `TargetProcessSignatureSignerThumbprint`, `TargetProcessSize`, `TargetProcessUser`, `TargetProcessUserSID` |
| `file_create` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` |
| `file_read` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` |
| `file_write` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `FirstBytes`, `StackTrace`, `MinimalStackTrace` |
| `file_rename` | `Path`, `TargetPath`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` |
| `file_remove` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `StackTrace`, `MinimalStackTrace` |
| `file_shadowcopy` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `CreateOptions`, `CreateOptionsStr`, `CreateDisposition`, `CreateDispositionStr`, `StackTrace`, `MinimalStackTrace` |
| `file_download` | `Path`, `TargetFilename`, `FileName`, `FileDriveType`, `Kind`, `SourceUrl`, `SourceUrlScheme`, `SourceUrlHost`, `SourceUrlPort`, `SourceUrlPath`, `SourceUrlQueryParams`, `SourceUrlUsername`, `SourceUrlPassword`, `UrlZone`, `ZoneId`, `HostUrl`, `ReferrerUrl`, `HostIpAddress`, `SourceIpAddress`, `AppZoneId`, `LastWriterPackageFamilyName`, `StackTrace`, `MinimalStackTrace` |
| `powershell_event` | `PowershellCommand`, `ScriptBlockText`, `PowershellScriptPath`, `Path`, `Signed`, `Signature`, `SignatureStatus`, `Md5`, `Sha1`, `Sha256`, `ScriptSize`, `ScriptNumberOfLines` |
| `url_request` | `RequestUrl`, `RequestUrlVerb`, `RequestUrlScheme`, `RequestUrlHost`, `RequestUrlPort`, `RequestUrlPath`, `RequestUrlQueryParams`, `RequestUrlUsername`, `RequestUrlPassword`, `UserAgent` |
| `login_event` | `Success`, `TargetUsername`, `TargetDomainName`, `TargetSid`, `SourceUsername`, `SourceDomainName`, `SourceSid`, `AuthenticationPackageName`, `WorkstationName`, `IpAddress`, `IpPort`, `Status`, `SubStatus` |
| `logout_event` | `TargetUsername`, `TargetDomainName`, `TargetSid` |
| `dns_query` | `QueryName`, `QueryType`, `QueryStatusCategory`, `IpAddresses`, `TextRecords`, `QueryStatus`, `QueryResults`, `Image`, `User` |
| `user` | `TargetUserName`, `TargetDomainName`, `TargetUserID`, `SourceUserID`, `SourceUserName`, `SourceDomainName`, `SourceLogonID`, `SourcePrivilegelist`, `TargetSAMName`, `TargetDisplayName`, `TargetPrincipalName`, `TargetHomeDirectory`, `TargetHomePath`, `TargetScriptPath`, `TargetProfilePath`, `TargetUserWorkstations`, `TargetPasswordLastSet`, `TargetAccountExpires`, `TargetPrimaryGroupId`, `TargetAllowedToDelegateTo`, `UserAccountControl`, `SIDHistory`, `NewUserName`, `OperationType` |
| `group` | `GroupName`, `DomainName`, `GroupID`, `SourceUserID`, `SourceUserName`, `SourceDomainName`, `SourceLogonID`, `SourcePrivilegelist`, `TargetSAMName`, `SIDHistory`, `OldGroupType`, `NewGroupType`, `TargetMemberName`, `TargetMemberID`, `OperationType` |
| `amsi_scan` | `AppName`, `ContentName`, `TextPayload` |
| `service` | `ServiceName`, `IsRemote`, `Image`, `ServiceStartType`, `ServiceStartTypeStr`, `ServiceCommandLine`, `ServiceType`, `ServiceTypeStr`, `ServiceAccount`, `ControlCode`, `ControlCodeStr`, `SourceUserID`, `SourceUserName`, `SourceDomainName`, `OperationType` |
| `scheduled_task` | `TaskName`, `TaskPath`, `Image`, `SourceUserName`, `SourceUserId`, `SourceDomainName`, `IsRemote`, `TaskContent`, `SourceLogonId`, `ClientProcessId`, `RpcCallLocality`, `SpawnedProcessPid`, `ProcessPriority`, `OperationType`, `FirstActionCommandLine`, `NumberOfTriggers`, `NumberOfActions`, `TaskCommands`, `PrincipalUserId`, `LogonType`, `RunLevel`, `PrincipalGroupId`, `TaskEnabled`, `TaskHidden`, `ExecutionTimeLimit`, `TaskPriority` |
| `eventlog` | `LogName`, `EventID`, `Provider`, `Message`, `Computer`, `Level`, `Task`, `Opcode`, `Keywords` |
| `win32k_getasynckeystate` | `ProcessId`, `Image`, `MsSinceLastKeyEvent`, `BackgroundCallCount` |
| `win32k_registerrawinputdevices` | `ProcessId`, `Image`, `UsagePage`, `UsagePageStr`, `ReturnValue`, `UsageId`, `UsageIdStr`, `WindowsCount`, `VisibleWindowsCount`, `StartModuleName`, `Flags`, `FlagsStr`, `ThreadInfoFlags`, `StartAddressProtection` |
| `win32k_setwindowshookex` | `ProcessId`, `Image`, `HookLibrary`, `HookFunction`, `ReturnValue`, `FilterType`, `FilterTypeStr` |

#### Linux (`product: linux`)

12 categories.

| Category | Fields |
|----------|--------|
| `process_creation` | `Image`, `CommandLine`, `CurrentDirectory`, `md5`, `sha1`, `sha256`, `User`, `RealUsername`, `EffectiveUsername`, `SavedUsername`, `RealGroup`, `EffectiveGroup`, `SavedGroup`, `ParentImage`, `ParentCommandLine`, `GrandparentImage`, `GrandparentCommandLine`, `Ancestors`, `MemfdName` |
| `process_ptrace` | `SourceImage`, `SourceProcessId`, `TargetImage`, `TargetProcessId`, `PtraceRequest`, `PtraceRequestStr`, `PtraceOptions`, `PtraceOptionsStr`, `TargetIsChild` |
| `bpf_event` | `Image`, `Kind`, `InstructionCount`, `BpfDump`, `ProgramLoaded`, `ProgramType`, `ProgramTypeStr`, `ProgramFlags`, `ProgramFlagsStr`, `ExpectedAttachType`, `ExpectedAttachTypeStr`, `FunctionHooked` |
| `library_event` | `Image`, `ImageLoaded`, `ImageSize`, `Hashes` |
| `filesystem_event` | `Kind`, `Path`, `TargetPath`, `Mode`, `PrettyMode`, `OldMode`, `PrettyOldMode`, `Uid`, `Gid`, `FileMd5`, `FileSha1`, `FileSha256`, `FileSize` |
| `network_connection` | `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `DestinationPort`, `Protocol`, `ProtocolNumber`, `Initiated`, `SourceIp`, `SourceIsIpv6`, `SourcePort` |
| `network_listen` | `Address`, `Port` |
| `network_rawsocket` | `SocketFamily`, `SocketType`, `SocketProtocol` |
| `login_event` | `Success`, `Kind`, `TargetUid`, `TargetUsername`, `TargetGid`, `TargetGroup`, `SourceUsername`, `SourceHost`, `Tty` |
| `logout_event` | `TargetUid`, `TargetUsername`, `TargetGid`, `TargetGroup`, `SourceUsername`, `SourceHost`, `Tty` |
| `url_request` | `RequestUrl`, `RequestUrlScheme`, `RequestUrlHost`, `RequestUrlPort`, `RequestUrlPath`, `RequestUrlQueryParams`, `RequestUrlUsername`, `RequestUrlPassword` |
| `dns_query` | `QueryName`, `QueryType`, `QueryStatusCategory`, `IpAddresses`, `TextRecords`, `Image`, `User` |

#### macOS (`product: macos`)

6 categories.

| Category | Fields |
|----------|--------|
| `process_creation` | `Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `ParentCommandLine`, `GrandparentImage`, `GrandparentCommandLine`, `md5`, `sha1`, `sha256`, `Ancestors`, `RealUsername`, `EffectiveUsername`, `RealGroup`, `EffectiveGroup`, `CdHash`, `Signed`, `SignatureTeamId`, `SignatureSigningId`, `CodesigningFlags`, `CodesigningFlagsStr`, `IsPlatformBinary` |
| `library_event` | `Image`, `ImageLoaded` |
| `filesystem_event` | `Kind`, `Path`, `TargetPath`, `Mode`, `PrettyMode`, `OldMode`, `PrettyOldMode`, `Uid`, `Gid`, `FileMd5`, `FileSha1`, `FileSha256`, `FileSize` |
| `network_connection` | `DestinationPort`, `DestinationIp`, `DestinationNames`, `DestinationHostname`, `DestinationIsIpv6`, `Image`, `Initiated`, `Protocol`, `ProtocolNumber`, `SourcePort`, `SourceIp`, `SourceIsIpv6`, `User` |
| `login_event` | `Success`, `LoginMethod`, `TargetUsername`, `SourceAddress` |
| `logout_event` | `TargetUsername`, `LogoutMethod`, `SourceAddress` |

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
| `strings` | string | optional | YARA string section body, one definition per line, without the `strings:` header. When it is absent, the rule has no `strings:` section. |
| `condition` | string | yes | YARA condition body, without the `condition:` header. |
| `imports` | list[string] | optional | YARA modules (`pe`, `elf`). Each becomes `import "<module>"`. |

#### `yara.meta`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `context` | list[string] | yes | Scan contexts. The value `file` is rewritten from `os`, each OS in the order written: `Windows` → `file.pe`, `MacOS` → `file.macho`, `Linux` → `file.elf`, so `os: [Windows, Linux]` writes `file.pe,file.elf`. Other context values are kept in place. |
| `os` | string \| list[string] | yes | `Windows`, `MacOS`, or `Linux`, or a non-empty list of them without duplicates (`harfanglab_yara_os`). Written to meta `os`, a list joined with commas (`os = "Windows,Linux"`). **Unverified:** that HarfangLab reads a comma-joined `os` as several systems; no stock file was checked for it ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md), unresolved question 3). |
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
| `harfanglab_yara_os` | Decomposed form: a `meta.os` list is not empty and names no OS twice. |
| `harfanglab_yara_score` | Decomposed form: an integer `meta.score` is from 0 to 100. |
| `harfanglab_yara_rule_name` | Decomposed form: the YARA rule name deploy derives from the rule `name` is not a YARA keyword, keeps only ASCII letters, digits, and `_`, and is at most 128 characters. A name such as `Condition` derives `condition`, `Détection` keeps `é`, and a 140-character name derives a 140-character identifier. YARA-X refuses the first two; the 128-character bound is kept so that the derived name stays one libyara takes too. |

### YARA profile

The [HarfangLab profile](../languages/yara-1.0.md#platform-profiles) of the YARA language: `yara_x_syntax: refused`, UTF-8, no size limit, one or more YARA rules per `signature`, and confirmed modules `pe`, `elf`, `math`, `hash`, and `time`.

While `yara_x_syntax` is `refused`, [YARA-X-only syntax](../languages/yara-1.0.md#yara-x-only-syntax) in `yara.signature` or the rule the decomposed form assembles is the error `yara_x_only_syntax`. HarfangLab does not document its YARA engine. The profile moves to `allowed` once a live deploy confirms HarfangLab takes that syntax ([RFC 0020](../../rfcs/0020-yara-x-reference-language.md)). Every other YARA error is YARA-X's, under every profile.

Every non-private rule of a `signature` SHOULD set meta `context`. A missing `context` is `yara_meta_missing`. A value that is not a comma-joined list, without blanks, of `file`, `memory`, `file.pe`, `file.elf`, and `file.macho` is the `harfanglab_yara_context` [advisory](../validation.md#platform-advisories). `file`, `memory`, and `file,memory` are the values HarfangLab's published rules use. `file.pe`, `file.elf`, and `file.macho` are the values the decomposed form's `os` rewrite writes, alone or with others (`file.pe,memory`). The advisory applies to the decomposed form too, on the `context` deploy writes. A present `context` that is not a string is the advisory, not `yara_meta_missing`. No HarfangLab document defines the key ([RFC 0015](../../rfcs/0015-yara-language.md#harfanglab-yara)).

### Advisories

[Platform advisories](../validation.md#platform-advisories) of a HarfangLab block, warnings that never fail validation. `harfanglab_yara_context` is in the [YARA profile](#yara-profile).

| Code | Condition |
|------|-----------|
| `harfanglab_block_not_stable` | `action` is `Alert & Block` or `Alert, Block & Quarantine`, and `maturity` is not `Stable` (the default `Experimental` included). HarfangLab blocks and quarantines only with a stable rule, so the rule only alerts. Reported at `configurations.harfanglab.action`. |

### Deploy

| Block status strategy | HarfangLab result |
|-----------------------|-------------------|
| `DISABLEMENT` | Sigma rule disabled (`global_state: disabled`, `enabled: false`). A YARA rule is still created or updated with the `action` mapping. |
| `DELETION` | The Sigma or YARA rule deleted by `metadata.uuid`. |
| any other | Create or update by `metadata.uuid`. |

Both kinds are addressed at `<endpoint><uuid>/`, the uuid one path segment: an update is a `PUT` there, a delete a `DELETE` there (a 404 whose JSON has a string `detail` is `skipped`, already gone, as [deployment](../deployment.md) says; any other 404, a page or an empty answer, fails the rule; a route 404 that carries `detail` cannot be told apart and reads `skipped` too), and a `PUT` the tenant answers 404 is followed by a `POST` to `<endpoint>` whose body carries the uuid as `id`. A YARA file is therefore created under the id its update and delete use ([opentide#3574](https://github.com/opentidehq/opentide/issues/3574)).

The tenant `source_id` is sent with the rule. A HarfangLab tenant takes both kinds of rule: the block's `sigma` or `yara` key alone selects the compiler and the HarfangLab endpoint (`SigmaRule` or `YaraFile`), for create, update, and delete. A tenant configuration carries no rule kind; an implementation MUST NOT skip or fail a rule because of a tenant setting about its kind.

A YARA rule's `content` is `yara.signature` in the signature form, verbatim, and the assembled rule in the decomposed form. Every other part of the YARA deploy is the same for both forms: endpoint, payload fields, name, identity, and the status strategy table above.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run. HarfangLab needs no lookup and no adoption: the address of the rule is derived from the rule, the rule id, the lower-case `metadata.uuid`, one path segment of `<endpoint><uuid>/` for both a Sigma and a YARA rule, which deploy already uses for the `PUT`, the `POST` after a `404`, and the `DELETE` ([Deploy](#deploy)). A rerun, or a second open change that deploys the same rule to the tenant, therefore addresses the same remote rule and never creates a second one. Deploy MUST NOT list the tenant's rules to find a rule it created earlier. The [deploy decisions](../deployment-state.md#deploy-decisions) that need a marker lookup (adoption, row 3b) do not apply: there is no binding that can go stale.

**The inflight id record.** A pull or merge request run that created or updated the rule on a tenant records the derived address, the rule id (the lower-case `metadata.uuid`), in `.opentide/inflight/deployment/<uuid>.json` under `platforms.harfanglab.<tenant>`, and under `changes.harfanglab.<tenant>` the change that holds it ([inflight id record](../deployment-state.md#inflight-id-record)). It does so, so that `opentide deploy retire-staging` can remove the staging copy of a change that closed, under this rule: on a tenant that only a `PREVIEW` run reaches, the address is always recorded, because the record is that tenant's state; on a tenant that accepts `RELEASE`, it is recorded only when production does not deploy that address there (a new rule, or a renamed address until the change merges). A run with no change metadata, and a dry run, write no record. The platform keeps no shard binding, so the record is never read to find the rule: it is read only by retire.

**Retiring a closed pull request.** `retire-staging` removes the closed (unmerged) change from every list that names it. When no open change and no merged change holds the binding, the rule is deleted on the tenant, whether or not the default branch holds it, after the ownership check below, and never when a shard, or another record's binding or `displaced` or `duplicates` entry, binds the address; the binding is then removed. On a tenant that accepts `RELEASE`, retire also never deletes an address the fetched default-branch tip would deploy there (a rule on the tip that targets this platform and tenant with the same address). A failed ownership check leaves, it never fails: when a shard or another record binds the address, when the platform's own check below fails, or when the tip would deploy the address, retire leaves the rule, removes this record's binding, and logs `staging_retired` as left. `staging_retire_failed` is only for a delete the vendor refused or an answer retire cannot read. Limitation: unmerged content left on a tenant that deploys by both strategies is overwritten at that rule's next production deploy, as on any both-strategies tenant today. A binding that still lists a merged change is kept ([deployment state](../deployment-state.md#closed-without-merging)); on a tenant that accepts `RELEASE` the production fold removes it, because production deploys that address. A binding still held by another open or merged change deletes nothing. Retire never writes a shard. The scheduled run is a sweep over every record: it also retires a `PREVIEW`-only tenant's binding whose rule the default branch tip no longer holds, or no longer targets at that platform or tenant, and that no open change lists. The kind of the rule is not on the default branch, so retire reads both endpoints. For a binding that qualifies, per tenant:

1. `GET {url}/api/data/threat_intelligence/SigmaRule/<id>/`, then, when that is not found, `GET {url}/api/data/threat_intelligence/YaraFile/<id>/`.
2. A `404` with a string `detail` is not found, as [Deploy](#deploy) reads it. Not found on both endpoints counts as deleted. Any other failed read fails the binding.
3. A `200` goes to the ownership check. When it passes, `DELETE {url}/api/data/threat_intelligence/<kind>/<id>/` on the endpoint that answered. A `2xx` is deleted; a `404` with a string `detail` counts as deleted. Any other answer is `staging_retire_failed` (error, exit 1) and keeps the binding, with the closed change in its list, so the next run retries ([deployment state](../deployment-state.md#closed-without-merging)).

**Ownership before delete.** The id is the bare uuid, so it is not namespaced. Deploy sends the tenant `source_id` with every rule ([Deploy](#deploy)). Retire MUST delete only a rule whose id is the record's `object_uuid` and whose source is the tenant's `source_id`. A rule that answers another source, or none, is never deleted: retire leaves the rule, removes this record's binding, and logs `staging_retired` as left, with a message that the object was not proven opentide's. This is the strongest check the spec supports, because deploy writes no other opentide marker into a HarfangLab rule.

**Not verified.** The read's member that holds the source and its form (the spec lists the form of `source_id` as unverified in the [drift read-back](#drift-read-back)): if the answer carries no such member, or it differs in form, retire deletes nothing and reports the rule as not proven, which is the safe failure; that a route `404` carrying `detail` reads as not found (the spec says it cannot be told apart), so a wrong route can read as deleted; the `DELETE` answer for each kind. No live HarfangLab tenant has been run through a retire.

### Query validation

| Check | HarfangLab |
|-------|------------|
| `opentide validate` (offline, analysis engine) | YARA: `yara.signature`, and the rule the decomposed form assembles, under the [YARA language](../languages/yara-1.0.md). Sigma: checked under [sigma-1.0](../languages/sigma-1.0.md)'s `harfanglab` dialect, on [the assembled document](#the-assembled-document). |
| `opentide validate query` (offline) | yes: the same YARA check, and a `.yar` or `.yara` file under the `harfanglab` profile; a `.sigma`, `.yml`, or `.yaml` file under the `harfanglab` dialect |
| `opentide validate query --live` | no (`supported: false`) |

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET {url}/api/data/threat_intelligence/SigmaRule/{uuid}/` or `YaraFile/{uuid}/`.
- **Answer.** A JSON object, the written members under the write's names. A YARA file is expected as its dry-run body has it.
- **`hl_status` promoted by HarfangLab.** HarfangLab promotes a testing rule to stable by itself. A Sigma rule whose body sends `hl_status: testing` and that the tenant holds as `stable` MUST NOT be a difference; it is `in_sync` on that member. Every other `hl_status` held against the one sent is a difference, `stable` sent and `testing` held included. Fixtures `sigma_hl_status_promoted_to_stable` and `sigma_hl_status_demoted_to_testing` ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md), [opentide#4215](https://github.com/opentidehq/opentide/issues/4215)).
- **Not found.** A `404` with a JSON `detail` is `missing`. A route `404` answers the same way, so a wrong route reads every rule `missing`; that is never in sync, since a HarfangLab disable of an absent rule creates it. Any other `404` is `not_reached`.
- **Unverified.** The read member names; whether `YaraFile` answers `enabled`, `block_on_agent` and `quarantine_on_agent` (if so, every YARA file reads `drifted` until this spec decides); the members HarfangLab writes (`id`, `creation_date`, `last_update`, `hits`, `rule_level`); the form of `source_id`.

The fixtures of this read-back are synthetic: no recorded HarfangLab answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, no query validation, external ids
- [yara-1.0](../languages/yara-1.0.md) — the YARA language, `YaraSignature`, and the HarfangLab profile
- [sigma-1.0](../languages/sigma-1.0.md) — the Sigma language and its `harfanglab` dialect, whose catalogue is [here](#sigma-catalogue)
- [deployment-state.md](../deployment-state.md) — `external_id_unused` in migration; HarfangLab has no shard entry
- [rule-1.0.md](../objects/rule-1.0.md) — `response.alert_severity` feeds level and score
- [metadata.md](../metadata.md) — uuid, author, organisation, dates

## Defaults & overrides

| Field | Default |
|-------|---------|
| `maturity` | `Experimental` |
| `confidence` | `Moderate` |
| `action` | `Alert` |
| Sigma level / YARA score | from `response.alert_severity`, else medium / 50 |
| Rule id | `metadata.uuid` |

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
| 1.10 | 2026-12-19 | Sigma is checked offline ([RFC 0036](../../rfcs/0036-sigma-language.md), [sigma-1.0](../languages/sigma-1.0.md), draft until the RFC is accepted): the answers to the Sigma questions of [specifications#68](https://github.com/opentidehq/specifications/issues/68) (Sigma 2.1.0; [21 modifiers](#modifiers), a spec modifier outside them a warning; 55 (product, category) pairs and 740 field entries in the [catalogue](#sigma-catalogue); a selection is one AND map, entries with the same `name` merge, and a repeated field with the same modifiers is `sigma_duplicate_key`), [the assembled document](#the-assembled-document), and [where each diagnostic is reported](#where-a-diagnostic-is-reported). The "Sigma: not checked" row of the validation table is replaced. The YARA questions of #68 stay as 1.2 to 1.5 answered them. Schema id unchanged. |
| 1.11 | 2026-12-21 | Pull-request staging: no lookup, the rule id is `metadata.uuid`; a pull or merge request run records it in the inflight id record, and `retire-staging` deletes a closed change's rule (`DELETE <endpoint><uuid>/`, not-found counted as deleted) only when the rule read back carries the tenant's `source_id`; otherwise it is kept and reported (`staging_retire_failed`). ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)). The record is kept for a `PREVIEW`-only tenant's address always, and for a tenant that accepts `RELEASE` only for an address production does not deploy there; retire deletes a binding with no open and no merged holder whether or not the default branch holds the rule, after the ownership check and never when a shard or another record binds it. Schema id unchanged. Retire never deletes an address the fetched default-branch tip would deploy on a tenant that accepts `RELEASE`; a failed ownership check, a shard or other record binding the address, or that guard leaves the rule, removes the binding, and logs `staging_retired` as left (`staging_retire_failed` stays for a refused delete or an unreadable answer); limitation: unmerged content on a both-strategies tenant is overwritten at the rule's next production deploy. |
| 1.13 | 2026-12-22 | HarfangLab 6.3 rule block corrections ([RFC 0043](../../rfcs/0043-harfanglab-rule-block-corrections.md), epic [opentide#4227](https://github.com/opentidehq/opentide/issues/4227)). Sigma: OR groups, an optional `group` on selections (`harfanglab_sigma_group_mixed`), with deploy now refusing `sigma_duplicate_key`, which it deployed before by keeping the last entry ([opentide#4204](https://github.com/opentidehq/opentide/issues/4204)); `logsource.service`, with `category` optional beside it, four named [services](#services) (their spellings unverified), and `event_data.` and `user_data.` fields ([opentide#4205](https://github.com/opentidehq/opentide/issues/4205)); an empty `group` or `service` is `harfanglab_sigma_empty`; a Sigma rule name of at most 100 characters (`harfanglab_sigma_name`, [opentide#4219](https://github.com/opentidehq/opentide/issues/4219)); a selection `value` takes `null` and lists of strings, numbers, and `null`, and a decimal in a comparison is [sigma-1.0](../languages/sigma-1.0.md)'s `sigma_comparison_decimal` ([opentide#4220](https://github.com/opentidehq/opentide/issues/4220)). A text correction: a list `value` no longer names booleans, which earlier versions listed and the opentide model never took. YARA: decomposed YARA takes several `os` (`harfanglab_yara_os`; the comma-joined meta line unverified), an integer `score` from 0 to 100 (`harfanglab_yara_score`), and no `strings` ([opentide#4222](https://github.com/opentidehq/opentide/issues/4222)). The advisory `harfanglab_block_not_stable`, and drift no longer reports a rule HarfangLab promoted from testing to stable ([opentide#4215](https://github.com/opentidehq/opentide/issues/4215)). New refusals: a Sigma rule name over 100 characters, which the tenant refused already; a duplicate key at deploy, which `validate` already refused; an empty `group` or `service`. Schema id unchanged. |
