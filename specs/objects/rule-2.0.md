---
spec: rule
version: "2.0"
schema_id: rule::2.0
status: normative
supersedes: null
---

# Detection rule (MDR, `rule::2.0`)

## Summary

A `rule::2.0` file has the shape of a threat or an objective: the identity at the root (`name`, `metadata`, `references`) and the content in one block named after the object, `rule`. The block says what the rule detects (`description`, `requirements`, `mitre_attack`), when it is wrong (`fidelity`), how to judge one of its alerts (`analysis`), and how each platform runs it (`detection`, one block per platform).

This is a breaking revision. [rule-1.0](rule-1.0.md) and [rule-1.1](rule-1.1.md) stay normative and are not deprecated: a rule moves by an explicit [migration](#migration). The payload of every platform block is unchanged; only its place and its [envelope](#platform-block) differ. The design and its reasons are in [RFC 0012](../../rfcs/0012-rule-document-shape.md).

<Callout type="warning">
**No opentide release registers `rule::2.0` yet.** A released opentide refuses a file that declares it (`unknown_schema`). Until a release registers it, this spec MAY be amended in place ([versioning](../versioning.md#when-a-revision-is-fixed)). Do not write rules on it before then.
</Callout>

## Requirements

### Document

- The document MUST declare `metadata.schema: rule::2.0`.
- The root MUST hold `name`, `metadata` and `rule`, MAY hold `references`, and MUST hold nothing else.
- A root key of `rule::1.x` (`description`, `status`, `severity`, `techniques`, `platforms`, `configurations`, `detection_model`, `response`, `file`) MUST be rejected as `rule_legacy_key`, and so MUST the same key directly under `rule` (`description` aside, which is a field there). The message MUST name the place of the content in this revision ([Where 1.x content goes](#where-1x-content-goes)). `configurations` and `platforms` MUST be rejected even when they are empty or `null`. The generic unknown-key error MUST NOT be reported for the same key.
- Every other unknown key, at any depth, MUST be an error.
- A `rule` key on a `rule::1.0` or `rule::1.1` document MUST be reported as `rule_body_requires_2_0`.
- `metadata` is [metadata](../metadata.md)'s, with its rules for a rule's `uuid`. `metadata.reviewed` MAY be present and has the meaning, the forms and the [staleness rule](#review-staleness) it has on `rule::1.1`. Implementations MUST NOT write it.
- A platform, or a plugin that declares one, MUST NOT define a payload field named like an [envelope](#platform-block) field, or named `contract`, `release` or `active`. These three names are reserved: a later revision of the rule may use them, and in this revision they are unknown keys, as is `rule.contract`.

### Content

- `rule.description` MUST be present and not blank.
- Each entry of `rule.requirements` MUST be the UUID of an objective, or of a requirement defined under one, in the workspace (`invalid_uuid`, `invalid_ref`), listed once (`rule_requirement_duplicate`).
- `rule.mitre_attack` entries MUST be technique ids of `att&ck` (pin `att&ck::1.2`).
- The rule's [resolved techniques](#attck-techniques) MUST be its own list when that is not empty, and the inherited ones otherwise. The two MUST NOT be merged.
- Each `fidelity.false_positives[].name` MUST be unique among the rule's false positives (`false_positive_duplicate`), and each `fidelity.blind_spots[].name` among its blind spots (`blind_spot_duplicate`). Other fields and other features refer to an entry by this name.
- Each `fidelity.blind_spots[].covered_by` entry MUST be the UUID of another rule, or of a requirement definition, in the workspace (`invalid_ref`).
- `rule.analysis`, when present, MUST set at least one of its fields (`empty_analysis`).
- An analysis step MUST have a `question`, unique in the rule (`analysis_question_duplicate`), and `guide` or at least one search (`empty_analysis_step`).
- A step's `false_positive` MUST be the `name` of an entry of `fidelity.false_positives` (`unknown_false_positive`).
- A search MUST meet the rules of [Searches](#searches).

### Platform blocks

- `rule.detection` MUST hold only platform identifiers of the [registry](../platforms/index.md#platform-capability-matrix), or of a loaded plugin (`rule_platform_unknown`). Their order has no meaning.
- `rule.detection` MAY be absent, `null` or empty: the rule is a valid draft that deploys nowhere. A platform key whose value is `null` is a platform without a block.
- Every block MUST set `status` and `alert_severity`, whether or not it is enabled.
- A block's payload MUST validate against its platform spec, with the meaning and the codes it has on `rule::1.x`. Finding paths MUST be the paths of this document (`rule.detection.sentinel.query`).
- A block's `schema`, when set, MUST be a canonical identifier (`platform::<key>::<major>.<minor>`) of its own platform that a platform spec defines (`rule_block_schema`). Legacy identifiers (`sentinel::2.4`), which 1.x accepts, MUST be rejected.
- `contributors` MUST NOT be set on a block (`rule_legacy_key`): authorship is `metadata.author` and `metadata.contributors`.
- The external-id keys are refused on every block ([platforms](../platforms/index.md#external-rule-ids)), as on 1.x.
- A severity for the whole rule MUST NOT be authored. It is [derived](#severity).

### Reading and writing

- Every feature MUST read the rule from the paths of the revision it declares ([versioning](../versioning.md)). Where another spec names a `rule::1.x` path, [platforms](../platforms/index.md#where-a-rule-revision-puts-each-field) says what it is here.
- A rule's identity on a tenant, its deployment-state shard, its inflight id record and its marker are keyed by `metadata.uuid` and the platform. Moving a file to this revision MUST NOT create, adopt, rename or retire anything on a tenant.
- A write-back by [drift fix](../drift.md#toward-the-repository) is an edit of the object, as on [rule-1.1](rule-1.1.md): `metadata.modified` and `metadata.version` change, and the rest of the file is left byte for byte.
- Promotion ([deployment](../deployment.md#status-changes-and-promotion)) MUST rewrite `rule.detection.<platform>.status` in place and nothing else.

## Definition

### Top level (DetectionRule)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Rule display name |
| `metadata` | ObjectMetadata | yes | — | See [metadata.md](../metadata.md). Accepts optional `metadata.reviewed`. |
| `rule` | RuleBody | yes | — | The rule's content |
| `references` | ObjectReferences | no | null | External and internal references |

### `rule` (RuleBody)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `description` | string | yes | — | What the rule detects and how. Markdown. |
| `requirements` | list[string] | no | `[]` | UUIDs of the objectives and requirements the rule implements ([What the rule implements](#what-the-rule-implements)) |
| `mitre_attack` | list[string] | no | `[]` | ATT&CK technique ids (`att&ck::1.2`) the rule detects ([ATT&CK techniques](#attck-techniques)) |
| `fidelity` | RuleFidelity | no | null | Where the rule is wrong: false positives and blind spots |
| `analysis` | RuleAnalysis | no | null | How to work out whether an alert is real |
| `detection` | map[platform, block] | no | `{}` | One [platform block](#platform-block) per platform |

### What the rule implements

A **requirement** is an entry of an objective: `requirements[]` on [`objective::2.0`](objective-2.0.md), `signals[]` on `objective::1.x`. A rule names either in the same way, by UUID, so an objective's migration changes no rule. `objective::2.0` is a draft; this revision relies only on what that spec says stays: the name, the UUID, `reuse` and coverage. The alert a rule raises is its signal.

| `rule.requirements` lists | Direct coverage |
|---|---|
| nothing | none: a draft, or a rule with no objective |
| an objective | that objective, fully |
| a requirement | that requirement, and its owning objective partially |
| several entries | the union. An objective reached only through requirements is partial, and reports name those requirements. |

- A UUID is compared without regard to ASCII case and never trimmed, as every reference is.
- Let S be the union, over the entries, of `effective_requirements` of a listed objective, or of the listed requirement alone ([objective-2.0](objective-2.0.md)). The rule **indirectly** covers every objective that is not covered directly and whose effective requirements include one in S, with the reasons, the via-requirements and the stop at S that objective-2.0 defines. A listed requirement's owner is covered directly.
- A requirement listed beside an objective whose effective requirements hold it adds nothing: `requirement_covered_by_objective` (info).
- One entry gives exactly the coverage that `detection_model` with the same UUID gives on 1.x.

### ATT&CK techniques

The techniques of a rule on a platform are the first of these lists that is not empty:

1. the block's own list, where the platform's payload has one (`sentinel.alert.techniques`);
2. `rule.mitre_attack`;
3. the techniques inherited through `rule.requirements`: for each entry in order, those the objective reaches (its own `mitre_attack`, then its threats'), the objective of a requirement being its owner. Each id is kept once, where it first appears.

Sharing, coverage and documentation, which have no block, start at 2. **Resolved techniques** means 2 or 3. An explicit list wins whole, so a rule that detects one technique of a broad objective does not claim the others. Where a platform spec takes the union of the rule's `techniques` and the inherited ones, that union is the rule for 1.x documents; on this revision the platform takes the resolved techniques. Its filters (Enterprise only, ATT&CK v18) still apply after.

### `fidelity` (RuleFidelity)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `false_positives` | list[FalsePositive] | no | `[]` | Benign activity the rule fires on |
| `blind_spots` | list[BlindSpot] | no | `[]` | Malicious activity the rule stays silent on |

### `false_positives[]` (FalsePositive)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Short label, one line, unique in the list. Other fields refer to the entry by it. |
| `description` | string | no | null | What benign activity triggers the rule. Markdown. |
| `frequency` | string | no | null | `common`, `occasional` or `rare` |
| `identify` | string | no | null | How an analyst recognises it. Markdown. |
| `tuning` | string | no | null | How it is excluded, or could be. Markdown. |
| `platforms` | list[string] | no | every platform | The platforms it occurs on (`rule_platform_unknown`) |

Elastic and HarfangLab have a `false_positives` list of their own. When the block leaves it unset, deploy sends the `name` of each entry that applies to that platform, in order; a list the block sets, an empty one included, is sent as it is.

### `blind_spots[]` (BlindSpot)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Short label, one line, unique in the list |
| `description` | string | no | null | What the rule cannot see, or assumes. Markdown. |
| `kind` | string | no | null | `evasion` (an adversary can avoid it), `visibility` (the data does not show it) or `assumption` (it holds only if something else does) |
| `platforms` | list[string] | no | every platform | The platforms it exists on (`rule_platform_unknown`) |
| `covered_by` | list[string] | no | `[]` | UUIDs of the rules or requirements that detect what this rule misses |
| `mitigations` | list[string] | no | `[]` | ATT&CK mitigations that prevent it, by `name` (`mitigations::1.0`: `Execution Prevention`) |

Each `covered_by` entry is a `compensates` relation from the entry to this rule. It never adds to this rule's coverage. A blind spot with neither `covered_by` nor `mitigations` is **open**, and a coverage report SHOULD list it.

`frequency` and `kind` are closed lists of this revision, not vocabularies.

### `analysis` (RuleAnalysis)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `responders` | string | no | `[deployment] default_responders` | The team that handles the alert, as `response.responders` on 1.x: a configured name, not a vocabulary |
| `playbook` | string | no | null | Playbook identifier or URL: what takes over once the alert is confirmed |
| `summary` | string | no | null | What an alert means and how to approach it. Markdown. |
| `steps` | list[AnalysisStep] | no | `[]` | The questions to answer, in order |

Containment and remediation are not part of a rule. They depend on the asset and the incident, and belong to the playbook.

### `steps[]` (AnalysisStep)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `question` | string | yes | — | What the step establishes, one line, unique in the rule |
| `guide` | string | no | null | How to answer it. Markdown. |
| `searches` | list[AnalysisSearch] | no | `[]` | Queries that answer it. Several are alternatives: run those of the platforms you work in. |
| `verdicts` | AnalysisVerdicts | no | null | What each answer means |
| `false_positive` | string | no | null | The false positive that a `benign` verdict here identifies |

### `verdicts` (AnalysisVerdicts)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `benign` | string | no | null | The evidence that the alert is not malicious. Markdown. |
| `suspicious` | string | no | null | The evidence that calls for the next step. Markdown. |
| `malicious` | string | no | null | The evidence that the alert is real. Markdown. |

`verdicts`, when present, MUST set at least one of the three (`empty_verdicts`). Steps are read in order. `benign` and `malicious` are decisive and end the analysis; `suspicious`, or no matching verdict, goes on to the next step. A step cannot name another step.

### Searches

#### `searches[]` (AnalysisSearch)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | One line, unique across the rule's steps: the search's handle |
| `description` | string | no | null | What the result shows. Markdown. |
| `platform` | string | yes | — | Where it runs: a platform identifier. It need not have a block in the rule. |
| `language` | string | no | null | The query language, on a platform with several |
| `parameters` | map[name, entity] | no | `{}` | The inputs, each with its entity type (`signal.entities::1.0`, stage-scoped: `Host::Hostname`) |
| `window` | SearchWindow | no | null | The time range around the alert |
| `query` | string | yes | — | The query, with `{{name}}` where a parameter's value goes |

The language follows from `platform`:

| `platform` | Language | `language` |
|---|---|---|
| `sentinel`, `microsoft_defender` | KQL | not set |
| `splunk` | SPL | not set |
| `sentinel_one` | PowerQuery ([sentinel-one-1.0](../platforms/sentinel-one-1.0.md#query-validation)) | not set |
| `crowdstrike` | CQL | not set |
| `carbon_black_cloud` | Lucene, Carbon Black dialect | not set |
| `graylog` | Lucene, Graylog dialect | not set |
| `harfanglab` | the telemetry search of `opentide query`: a source and its filters | not set |
| `exabeam` | [Exabeam Query Language](../languages/exabeam-1.0.md), profile `search` | not set |
| `google_secops` | [YARA-L search](../languages/yara-l-1.0.md#text-forms) | not set |
| `datadog` | [Datadog search syntax](../languages/datadog-1.0.md), profile `search` | not set |
| `elastic` | the one `language` names | required: `kuery`, `lucene`, `eql` or `esql` |
| `sysdig`, `bitdefender`, or a plugin that declares no search language | none: the query is documentation | not set |

A `language` missing on `elastic`, set on another platform, or outside the four names is `search_language`. A search on a platform with no search language is `search_not_runnable` (warning).

#### Parameters

- A parameter's name MUST match `[a-z][a-z0-9_]*` (`search_parameter_name`).
- `{{name}}`, with optional spaces inside the braces and a name of that form, is a **placeholder**. Other text in double braces is query text. A placeholder whose name is not in `parameters` is `search_parameter_undeclared`: a query that needs that literal text has to build it another way. A declared parameter that no placeholder uses is `search_parameter_unused` (warning).
- A placeholder stands for one whole string literal, so it is written without quotes: `where DeviceName == {{device}}`. A placeholder inside a quoted literal or a comment is `search_placeholder_position`.
- To check a query offline, an implementation MUST put a string literal of the query's language in place of each placeholder, and map positions back to the query as written.
- To run it, an implementation MUST put the value in as a string literal, quoted and escaped for the language, such that the language reads exactly one literal token there whose value is the value given. When it cannot establish that, for the value or for the language, it MUST refuse to run the search. It MUST NOT insert a value as plain text.
- Every declared parameter MUST be given a value to run the search.

#### `window` (SearchWindow)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `before` | string | no | zero | How far before the alert's time the range starts |
| `after` | string | no | zero | How far after it the range ends |

A `window` MUST set `before`, `after` or both, each an ISO 8601 duration of weeks, days, hours, minutes and seconds in whole numbers, longer than zero (`PT15M`, `P7D`, `P1DT6H`). Years and months are refused, since their length varies. Any fault is `search_window`. For an alert at time `t` the range is from `t − before` to `t + after`. A search with a `window` MUST NOT run without an alert time. A search with none runs over the range its runner is given.

#### Checking a search

- `opentide validate` checks each search offline with the engine of its language where there is one, as it checks a block's query, and reports that engine's codes at the search's `query`. Where there is none (PowerQuery, the HarfangLab telemetry search), the search MUST NOT be reported as checked.
- `opentide validate query --live` MAY send a search to the tenants of a platform with a live check, with the literals of the offline check in place of the placeholders.
- A search on a platform the workspace has not enabled is `search_platform_not_enabled` (warning).
- A search is never deployed as a rule, and a fault found only by a search's language engine MUST NOT hold back the deploy of the rule's blocks.

### Rendering the analysis

Where a platform sends analysis guidance, it sends this Markdown, unless the block sets its own field: Elastic's `note` ([elastic-1.0](../platforms/elastic-1.0.md)) and Datadog's `## Triage and response` section ([datadog-1.0](../platforms/datadog-1.0.md)). The platform's own limits still apply. The parts, those that exist only, are joined by one blank line, each text trimmed of blank lines at its ends:

1. `summary`.
2. For each step, in order: `### <n>. <question>`, counted from 1; then `guide`; then for each search a line `**<name>** (<platform>)`, or `**<name>** (<platform>, <language>)`, its `description`, and its `query` as written in a fenced code block whose fence is longer than any run of backticks in the query; then one list with `- Benign: <text>`, `- Suspicious: <text>` and `- Malicious: <text>`, the lines after the first of a text indented by two spaces.

With no `summary` and no steps, nothing is sent. `responders` and `playbook` are not in the text.

### Platform block

A block is the **envelope**, which this revision defines and every platform shares, and the **payload**, which the platform's spec defines. Both sit directly in the block, with no wrapper between them.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | boolean | no | `false` | Whether the block takes part in deployment |
| `status` | string | yes | — | Deployment status of this block, a status of [deployment](../deployment.md) |
| `tenants` | list[string] | no | null | Tenants the block targets. Empty or omitted: every tenant the run reaches. |
| `alert_severity` | string | yes | — | Severity of this platform's alerts (`alert_severity::1.0`) |
| `name` | string | no | `""` | Rule name on this platform. Empty: the rule's `name`. |
| `schema` | string | no | null | The payload's schema, e.g. `platform::sentinel::1.0`. Omitted: the platform's default one ([versioning](../versioning.md#platform-block-revisions)). |
| `flags` | list[string] | no | null | Labels a [modifier](../modifiers.md)'s `conditions.flags` matches |
| `exclusions` | list[[entry](../exclusions.md#the-entry)] | no | null | Matches that are expected, on every tenant or on some, until a date ([exclusions](../exclusions.md)) |

**Deployment fields.** `enabled`, `status` and `tenants` say whether and where the block is deployed. Their meaning is [deployment](../deployment.md)'s, not this spec's, and nothing else in the rule reads them but the derived severity, sharing and documentation. A change to that model replaces fields of this group in place and moves no other key.

**A rule is deployable** when at least one block has `enabled: true`.

The payload's schema identifiers are those of [platforms](../platforms/index.md#summary). A new platform is a new optional key of `rule.detection`; it does not change this revision.

### Severity

`alert_severity` takes the place of `response.alert_severity`, one value per platform. It is not called `severity`, because five payloads have a field of that name: Bitdefender, Exabeam and Google SecOps with scales of their own, Elastic as a value or a mapping, and CrowdStrike as an override.

- Where the payload has a severity or priority of its own (`sentinel.alert.severity`, `crowdstrike.severity`, `sysdig.priority`, `elastic.severity`), that field wins when set, as on 1.x. When it is unset, deploy maps `alert_severity` with the platform spec's table for `response.alert_severity`. Splunk 1.0 (outside `trigger.severity`), Carbon Black Cloud and HarfangLab read `alert_severity` directly. A [Splunk 2.0](../platforms/splunk-2.0.md) payload writes every severity it sends, so nothing in it reads `alert_severity`. The defaults a platform spec gives for a missing `response.alert_severity` are never reached.
- A [backtest](../backtest.md) `conditions.severity` matches the block's `alert_severity`.
- A [modifier](../modifiers.md) MUST NOT edit it. The payload's own severity, where there is one, may be modified as on 1.x.
- **The rule's severity** is the highest `alert_severity` among its enabled blocks (`Informational` < `Low` < `Medium` < `High` < `Critical`), or `Informational` when none is enabled. Sharing, documentation and sorting use it. A vendor's own severity field does not enter it.

### Status outside deploy

A rule matches a sharing block's `rule_statuses` ([sharing](../sharing.md)) when an enabled block has a status in the list, whether or not the workspace has enabled that platform. A rule with no enabled block matches nothing: there is no root `status` to fall back to.

### Vocabulary pins

`["rule::2.0"]` of [schemas/pins/rule.toml](../../schemas/pins/rule.toml): `metadata.tlp`, `rule.mitre_attack`, `rule.fidelity.blind_spots.mitigations`, `rule.analysis.steps.searches.parameters.*` and `rule.detection.*.alert_severity`. A `*` stands for any one key of a map ([metaschema-keywords](../metaschema-keywords.md#schema-pin-resolution)).

### Validation codes

Structural faults without a code here (a missing field, a wrong type, an unknown key, a value outside a closed list or a vocabulary) are the model's and the vocabulary check's own errors. A path is the document's, list positions counted from 0.

| Code | Severity | When | Path |
|---|---|---|---|
| `rule_legacy_key` | error | a `rule::1.x` root key at the root or under `rule`, or `contributors` on a block | the key |
| `rule_body_requires_2_0` | error | `rule` on a `rule::1.x` document | `rule` |
| `rule_platform_unknown` | error | a key of `rule.detection`, or an entry of `platforms` or a search's `platform`, names no platform | the key or value |
| `rule_block_schema` | error | a block's `schema` is not a canonical identifier of its platform | `rule.detection.<platform>.schema` |
| `invalid_uuid` | error | an entry of `requirements` or `covered_by` is not a UUID | the entry |
| `invalid_ref` | error | an entry of `requirements` or `covered_by` does not resolve; `covered_by` names the rule itself | the entry |
| `rule_requirement_duplicate` | error | an earlier entry of `rule.requirements` is the same UUID | the later entry |
| `requirement_covered_by_objective` | info | a listed requirement is an effective requirement of a listed objective | the requirement's entry |
| `false_positive_duplicate`, `blind_spot_duplicate` | error | an earlier entry of the list has the `name` | the later entry's `name` |
| `empty_analysis` | error | `rule.analysis` sets none of its fields | `rule.analysis` |
| `empty_analysis_step` | error | a step has neither `guide` nor a search | the step |
| `analysis_question_duplicate` | error | an earlier step has the `question` | the later step's `question` |
| `empty_verdicts` | error | `verdicts` sets none of its fields | `verdicts` |
| `unknown_false_positive` | error | a step's `false_positive` names no false positive of the rule | `false_positive` |
| `search_name_duplicate` | error | an earlier search of the rule has the `name` | the later search's `name` |
| `search_language` | error | `language` is missing, not allowed or unknown for `platform` | the search's `language`, or the search when it is missing |
| `search_not_runnable` | warning | `platform` has no search language | the search's `platform` |
| `search_platform_not_enabled` | warning | the workspace has not enabled `platform` | the search's `platform` |
| `search_parameter_name` | error | a parameter's name is not of the form above | the parameter |
| `search_parameter_undeclared` | error | a placeholder names no declared parameter | the search's `query` |
| `search_parameter_unused` | warning | no placeholder uses a declared parameter | the parameter |
| `search_placeholder_position` | error | a placeholder is inside a quoted literal or a comment | the search's `query` |
| `search_window` | error | a `window` with neither side, or a side that is not a duration of the form above | the side, or `window` |

Names are compared exactly, after trimming. Where two codes apply to one value, only the first in this table is reported.

### Review staleness

A `rule::2.0` document is **unreviewed** at instant `T` for a duration `W` when `metadata.reviewed` is absent or strictly earlier than `T − W`, as [rule-1.1](rule-1.1.md#review-staleness) defines for its own documents.

### Where 1.x content goes

| `rule::1.x` | `rule::2.0` |
|---|---|
| `description` | `rule.description` |
| `detection_model` | an entry of `rule.requirements` |
| `techniques` | `rule.mitre_attack` |
| `severity` (root) | none: derived |
| `status` (root) | none: each block's `status` |
| `response.alert_severity` | `alert_severity` on each block |
| `response.responders`, `response.playbook` | `rule.analysis.responders`, `rule.analysis.playbook` |
| `response.procedure.analysis` | `rule.analysis.summary` |
| `response.procedure.containment` | none: the playbook |
| `response.procedure.searches[]` | `rule.analysis.steps[].searches[]` |
| `configurations.<platform>`, `platforms.<platform>` | `rule.detection.<platform>` |
| a block's `contributors` | `metadata.contributors` |

### Migration

A migration to this revision MUST follow [versioning](../versioning.md): an explicit command, forward only, one file at a time, `metadata.schema` set and `metadata.version` untouched. It MUST refuse a file that does not validate as declared, and MUST NOT write a file it reports as needing a person. It is idempotent. "Reported" below means that the command names the 1.x path. It changes no other `metadata` field, except `contributors` when a block had some.

| Case | What the migration writes |
|---|---|
| `description`, `detection_model`, `techniques`, `response.responders`, `response.playbook` | Their new place, the value unchanged. An empty `techniques` is left out. |
| `response.alert_severity` is set | `alert_severity` on every block |
| `response.alert_severity` is not set | On each block, the severity that platform's deploy uses today: `Low` on Carbon Black Cloud and `Medium` on Sysdig when the rule has no `response`; `Medium` on Microsoft Defender, HarfangLab, Bitdefender, Graylog, Exabeam and Google SecOps; `Informational` otherwise |
| Root `severity` | Dropped. Reported when it differs from the derived severity, since a rule's MISP threat level changes. |
| Root `status` | Dropped. Reported when the rule has no enabled block, since it stops matching `rule_statuses`. |
| `file` | Dropped, reported |
| `response.procedure.analysis` | `rule.analysis.summary` |
| `response.procedure.containment` | Added to the end of `summary`, a blank line on each side of a `## Containment` heading, and reported: its place is the playbook |
| A search | One step: `question` and the search's `name` are its `purpose`, each run of white space one space, with ` (2)`, ` (3)`, … added to a repeat; `platform` is its `system`; `language` and `query` are kept. No parameter, window or verdict is invented. |
| A search whose `system` is not a platform identifier, or an `elastic` one with no `language` | **Needs a person.** An implementation MAY read an exact platform display name as its identifier. |
| A query that holds `{{name}}` in the form of a placeholder | **Needs a person** |
| `configurations.<platform>` | `rule.detection.<platform>` |
| `platforms.<platform>` | The same, when `configurations` does not hold the platform; **needs a person** when both do |
| A block's `contributors` | Added to `metadata.contributors`, each once, reported |
| A block's legacy `schema` | The platform's current identifier |

A migration SHOULD keep comments, key order, quoting, line endings and block scalars, and MUST read its result back and compare it with the document it meant to write before it replaces the file. It deploys nothing. What the next deploy sends is unchanged but for: the techniques of a rule whose own list and inherited ones differ, on the platforms that take their union on 1.x; the rendered analysis; HarfangLab's `rule_level_override` when `response.alert_severity` was not set; CrowdStrike's comment. The command MUST report which of these apply to a file.

## Relationships

- [versioning.md](../versioning.md): how revisions coexist, and when this one is fixed
- [rule-1.1.md](rule-1.1.md), [rule-1.0.md](rule-1.0.md): the previous shape, still valid and supported
- [metadata.md](../metadata.md): identity, `metadata.reviewed`, `references`
- [objective-2.0.md](objective-2.0.md): what `rule.requirements` names; effective requirements and indirect coverage. [objective-1.1.md](objective-1.1.md) and [objective-1.0.md](objective-1.0.md) call them signals
- [platforms/index.md](../platforms/index.md): the payload specs, and the paths of each rule revision
- [deployment.md](../deployment.md), [deployment-state.md](../deployment-state.md): statuses, promotion, pull-request staging, state keyed by `metadata.uuid`
- [validation.md](../validation.md), [modifiers.md](../modifiers.md), [backtest.md](../backtest.md), [drift.md](../drift.md), [sharing.md](../sharing.md), [sharing/misp-1.0.md](../sharing/misp-1.0.md)
- Vocabularies: `att&ck`, `alert_severity`, `mitigations`, `signal.entities`, `tlp`

## Defaults & overrides

| Setting | Source | Override |
|---------|--------|----------|
| Status enum | `deployment.toml` | `.opentide/configurations/deployment.toml` |
| `analysis.responders` | `[deployment] default_responders` | Per-rule YAML |
| Platform defaults | bundled `platforms/*.toml` | `.opentide/configurations/platforms/` |
| `status`, `alert_severity` of a block | none: required | Per-block YAML |

## Examples

```yaml
name: LSASS memory read by an unsigned process
metadata:
  uuid: 00000000-0000-4000-8003-000000000201
  schema: rule::2.0
  version: 3
  created: "2026-01-12"
  modified: "2026-11-20"
  reviewed: "2026-11-20"
  tlp: amber
  contributors: [Detection Engineering]
references:
  public:
    1: https://attack.mitre.org/techniques/T1003/001/
rule:
  description: |
    An unsigned process opens a handle to lsass.exe with VM_READ access.
  requirements:
    - 00000000-0000-4000-8099-000000000001
  mitre_attack: [T1003.001]
  fidelity:
    false_positives:
      - name: Backup and endpoint agents
        description: Backup software and some EDR agents read LSASS memory on a schedule.
        frequency: common
        identify: The process is signed by the vendor and runs from its install directory.
        tuning: Excluded per tenant by signer.
    blind_spots:
      - name: Access through a signed vulnerable driver
        description: A kernel driver reads LSASS memory without opening a process handle.
        kind: evasion
        mitigations: [Execution Prevention]
  analysis:
    responders: soc-l2
    playbook: https://playbooks.example.org/credential-theft
    summary: |
      A process read LSASS memory. Most alerts are backup or EDR agents: rule those out first.
    steps:
      - question: Is the reading process a known agent?
        guide: Check who signed the process and where it runs from.
        searches:
          - name: Signer and path of the reader
            platform: microsoft_defender
            parameters:
              device: Host::Hostname
              process: Host::Process
            window: { before: PT1H, after: PT15M }
            query: |
              DeviceProcessEvents
              | where DeviceName == {{device}} and FileName == {{process}}
              | project Timestamp, FolderPath, ProcessVersionInfoCompanyName, InitiatingProcessFileName
        verdicts:
          benign: Signed by a backup or EDR vendor, running from its install directory.
          malicious: Unsigned, or running from a user-writable path.
        false_positive: Backup and endpoint agents
      - question: Did the same binary run on other hosts?
        searches:
          - name: Same binary elsewhere
            platform: microsoft_defender
            parameters:
              sha256: Host::File Hash
            window: { before: P7D }
            query: |
              DeviceProcessEvents
              | where SHA256 == {{sha256}}
              | summarize count() by DeviceName
        verdicts:
          suspicious: Other hosts ran it in the last week.
  detection:
    sentinel:
      enabled: true
      status: STAGING
      alert_severity: High
      query: |
        DeviceEvents
        | where ActionType == "OpenProcessApiCall"
        | where FileName =~ "lsass.exe"
      scheduling:
        frequency: PT1H
        lookback: PT2H
      alert:
        title: LSASS memory read
        suppression: false
    splunk:
      enabled: true
      status: DEVELOPMENT
      alert_severity: Medium
      query: |
        index=edr EventCode=10 TargetImage="*lsass.exe"
```

The rule's severity is `High`. The Sentinel rule and the Splunk search alert at different severities, which 1.x cannot say.

### Valid fixtures

| Fixture | Demonstrates |
|---------|--------------|
| [rule-2.0.yaml](../../fixtures/valid/rule-2.0.yaml) | The example above |
| [rule-2.0-minimal.yaml](../../fixtures/valid/rule-2.0-minimal.yaml) | The least a rule with one block holds |
| [rule-2.0-draft.yaml](../../fixtures/valid/rule-2.0-draft.yaml) | A draft: no `detection` |
| [rule-2.0-searches.yaml](../../fixtures/valid/rule-2.0-searches.yaml) | Searches on several platforms: Elastic with `language`, Exabeam with a parameter, Splunk with a window, one with no window |
| [rule-2.0-payload-severity.yaml](../../fixtures/valid/rule-2.0-payload-severity.yaml) | `alert_severity` beside a payload's own `severity` (Bitdefender, Elastic, Exabeam, Google SecOps) |
| [cross-object/rule-2.0-requirements/](../../fixtures/cross-object/rule-2.0-requirements/) | A workspace: requirements of two objectives, coverage, inherited techniques, and the cross-file codes, with the expected results |
| [migration/rule-2.0/](../../fixtures/migration/rule-2.0/) | A `rule::1.0` file and the `rule::2.0` file its migration writes, and files that need a person |
| [rendering/](../../fixtures/rendering/) | The Markdown a platform is sent for the analysis of two of these rules |

### Invalid fixtures

| Fixture | Violation |
|---------|-----------|
| [rule-2.0-configurations.yaml](../../fixtures/invalid/rule-2.0-configurations.yaml) | The 1.x `configurations` wrapper (`rule_legacy_key`) |
| [rule-2.0-platforms.yaml](../../fixtures/invalid/rule-2.0-platforms.yaml) | The 1.x `platforms` dict (`rule_legacy_key`) |
| [rule-2.0-root-keys.yaml](../../fixtures/invalid/rule-2.0-root-keys.yaml) | Every other 1.x root key (`rule_legacy_key`, seven times) |
| [rule-2.0-legacy-body.yaml](../../fixtures/invalid/rule-2.0-legacy-body.yaml) | 1.x keys moved under `rule` with their old names (`rule_legacy_key`) |
| [rule-2.0-missing-body.yaml](../../fixtures/invalid/rule-2.0-missing-body.yaml) | No `rule` (`missing_field`) |
| [rule-1.1-rule-body.yaml](../../fixtures/invalid/rule-1.1-rule-body.yaml) | A `rule` block on `rule::1.1` (`rule_body_requires_2_0`) |
| [rule-2.0-platform-unknown.yaml](../../fixtures/invalid/rule-2.0-platform-unknown.yaml) | A key of `detection` that is no platform (`rule_platform_unknown`) |
| [rule-2.0-platform-on-rule.yaml](../../fixtures/invalid/rule-2.0-platform-on-rule.yaml) | A platform block directly under `rule` (`unknown_key`) |
| [rule-2.0-block-no-status.yaml](../../fixtures/invalid/rule-2.0-block-no-status.yaml), [rule-2.0-block-no-alert-severity.yaml](../../fixtures/invalid/rule-2.0-block-no-alert-severity.yaml) | A block without a required envelope field (`missing_field`) |
| [rule-2.0-block-contributors.yaml](../../fixtures/invalid/rule-2.0-block-contributors.yaml) | `contributors` on a block (`rule_legacy_key`) |
| [rule-2.0-block-schema.yaml](../../fixtures/invalid/rule-2.0-block-schema.yaml) | A legacy block `schema` (`rule_block_schema`) |
| [rule-2.0-contract.yaml](../../fixtures/invalid/rule-2.0-contract.yaml) | The reserved key `contract` (`unknown_key`) |
| [rule-2.0-requirements.yaml](../../fixtures/invalid/rule-2.0-requirements.yaml) | A UUID listed twice (`rule_requirement_duplicate`) and an entry that is no UUID (`invalid_uuid`) |
| [rule-2.0-fidelity.yaml](../../fixtures/invalid/rule-2.0-fidelity.yaml) | A repeated false positive (`false_positive_duplicate`), a repeated blind spot, a `frequency` and a mitigation outside their lists |
| [rule-2.0-analysis.yaml](../../fixtures/invalid/rule-2.0-analysis.yaml) | `empty_analysis_step`, `analysis_question_duplicate`, `empty_verdicts`, `unknown_false_positive` |
| [rule-2.0-empty-analysis.yaml](../../fixtures/invalid/rule-2.0-empty-analysis.yaml) | An `analysis` that sets nothing (`empty_analysis`) |
| [rule-2.0-searches.yaml](../../fixtures/invalid/rule-2.0-searches.yaml) | Each `search_*` error |
| [rule-2.0-search-query.yaml](../../fixtures/invalid/rule-2.0-search-query.yaml) | An Exabeam search its language refuses (`exabeam_parse_error`) |

## History

| Version | Date | Notes |
|---------|------|-------|
| 2.0 | 2026-12-23 | Amended before any release registers it: `exclusions` is a field of the [platform block](#platform-block) envelope, as on every block of `rule::1.x` ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 2.0 | 2026-12-23 | Amended before any release registers it: `rule.signals` is `rule.requirements`, `rule_signal_duplicate` is `rule_requirement_duplicate`, and `signal_covered_by_objective` is `requirement_covered_by_objective`, with [`objective::2.0`](objective-2.0.md) (accepted [RFC 0040](../../rfcs/0040-query-contracts.md), [specifications#307](https://github.com/opentidehq/specifications/issues/307)). No meaning changes. |
| 2.0 | 2026-12-23 | Initial spec from accepted [RFC 0012](../../rfcs/0012-rule-document-shape.md) ([specifications#24](https://github.com/opentidehq/specifications/issues/24)). Breaking: the content moves into `rule`, platform blocks into `rule.detection`; `configurations` and `platforms` are refused. No opentide release registers it yet. |
