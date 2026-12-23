---
spec: rule
version: "1.1"
schema_id: rule::1.1
status: normative
supersedes: null
---

# Detection rule (MDR, `rule::1.1`)

## Summary

A detection rule (MDR — Managed Detection Rule) is the deployable unit of detection content: metadata, severity, ATT&CK techniques, platform-specific query configurations, optional response playbook, and lifecycle status. Schema identifier: `rule::1.1`.

This revision adds optional `metadata.reviewed`. [rule-1.0.md](rule-1.0.md) (`rule::1.0`) stays normative. A rule opts in by setting `metadata.schema`. Platform blocks and every other field match `rule::1.0`.

## Requirements

- The document MUST declare `metadata.schema: rule::1.1`.
- `name`, `metadata`, and `description` MUST be present.
- `metadata.reviewed` MAY be omitted. Omitted means no recorded review.
- When `metadata.reviewed` is present, it MUST be an ISO 8601 date (`YYYY-MM-DD`) or datetime string, coerced to string on load, using the same forms as `metadata.created` and `metadata.modified`. A date-only value denotes 00:00:00Z on that date.
- Implementations MUST NOT write `metadata.reviewed` during validate, deploy, share, or template generation. Authors set it when a person reviews the rule.
- Consumers MUST NOT treat `metadata.created` or `metadata.modified` as a review time. Updating `reviewed` does not require a change to `metadata.version` or `metadata.modified`.
- `status` MUST be a valid deployment status from [deployment.md](../deployment.md) (default: `STAGING`).
- `severity` MUST be a value of the `alert_severity` vocabulary (pin `alert_severity::1.0`: `Informational`, `Low`, `Medium`, `High`, `Critical`; default: `Informational`). It is the rule's own severity, distinct from a threat's `severity`, which uses the `severity` (Threat Severity) incident scale.
- `techniques` MUST be a list of ATT&CK technique ids from vocabulary `att&ck` (pin `att&ck::1.2`). The list MAY be empty.
- `platforms` or `configurations` MUST contain at least one enabled platform block for deployable rules.
- `detection_model` when present MUST reference either a valid objective UUID or the UUID of a signal defined under an objective (`objective::1.0` or `objective::1.1`). A rule implements a whole objective or one of its signals; both are referenceable by design. A signal reference implements that signal, and the rule's objective is the signal's owning objective. Indirect coverage of other objectives is derived from signal bindings on `objective::1.1` ([objective-1.1.md](objective-1.1.md)). A rule has a single `detection_model`.
- Platform blocks MUST validate against the platform schema identifier declared in each block's `schema` field.
- `references` MAY be omitted.
- A write-back by [drift fix](../drift.md#toward-the-repository) is an edit of the object: `metadata.modified` becomes the day of the fix and `metadata.version` rises by one step, an integer by 1 or a semantic version in its patch part ([drift](../drift.md#toward-the-repository)). It changes only fields with a reverse mapping and leaves the rest of the file byte for byte.
- Registry-backed methods (`deploy`, `validate`, `document`) require a bound opentide registry at runtime — not part of static YAML validation.

<Callout type="info">
**"Deployable rule" defined.** A rule is *deployable* when it contains at least one platform block (under `configurations` or legacy `platforms`) with `enabled: true`. A rule with no enabled platform block is still **valid** — for example a rule in `DESIGN` status being drafted — it simply will not deploy. Static validation never requires a platform block; only deployment does.
</Callout>

<Callout type="info">
**`configurations` vs `platforms`.** `configurations` is the typed, preferred form: each key (`sentinel`, `splunk`, …) maps to a validated platform model. `platforms` is a legacy flat dict kept for backward compatibility. New rules SHOULD use `configurations`; existing rules using the legacy `platforms` dict SHOULD be migrated to typed `configurations` blocks. Do not declare the same platform in both blocks.
</Callout>

## Definition

### Top level (DetectionRule)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Rule display name |
| `metadata` | ObjectMetadata | yes | — | See [metadata.md](../metadata.md). This revision accepts optional `metadata.reviewed`. |
| `description` | string | yes | — | Rule narrative (multiline YAML encouraged) |
| `status` | string | no | `STAGING` | Deployment lifecycle status |
| `severity` | string | no | `Informational` | `alert_severity::1.0` |
| `techniques` | list[string] | no | `[]` | MITRE ATT&CK technique ids (`att&ck::1.2`) |
| `platforms` | map[string, object] | no | `{}` | Legacy flat platform dict (prefer `configurations`) |
| `configurations` | RuleConfigurations | no | null | Typed per-platform configuration blocks |
| `references` | ObjectReferences | no | null | External and internal references |
| `detection_model` | string | no | null | UUID of the objective, or of a signal defined under an objective, that this rule implements (`objective::1.0` or `objective::1.1`) |
| `response` | RuleResponse | no | null | Alert and response configuration |

### Review staleness

Evaluated at instant `T`, for a positive duration `W` supplied by the consumer, a detection rule is **unreviewed** when any of the following holds:

1. `metadata.schema` is `rule::1.0` (that revision has no review field).
2. `metadata.schema` is `rule::1.1` and `metadata.reviewed` is absent.
3. `metadata.schema` is `rule::1.1` and the `reviewed` instant is strictly earlier than `T − W`.

A `reviewed` instant equal to `T − W` or later is not unreviewed. `W` is not a field on the rule. The predicate is a read and MUST NOT modify the rule.

### `response` (RuleResponse)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `alert_severity` | string | no | `Informational` | Alert severity vocabulary |
| `playbook` | string | no | null | Playbook identifier or URL |
| `responders` | string | no | `[deployment] default_responders` | Alert handling team. Free text, NOT a vocabulary: the team is per-organisation configuration (opentide#507) |
| `procedure` | ResponseProcedure | no | null | Analysis and containment procedure |

### `procedure` (ResponseProcedure)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `analysis` | string | yes | Analysis steps narrative |
| `searches` | list[ResponseSearch] | no | Supplemental hunt searches |
| `containment` | string | no | Containment guidance |

### `searches[]` (ResponseSearch)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `purpose` | string | yes | Why this search is run |
| `system` | string | yes | Target platform or system |
| `query` | string | yes | Query text |
| `language` | string | no | Query language, for a `system` with more than one. Omitted with `system: elastic`: unknown. |

`language` names the query language when `system` alone does not. With `system: elastic` it MUST be one of the names [elastic-1.0](../platforms/elastic-1.0.md) uses: `kuery` (KQL), `lucene`, `eql`, or `esql` (ES\|QL). `language` MUST NOT be set with any other `system`, because the system alone names the language: `sentinel` and `microsoft_defender` are KQL, `splunk` is SPL, `exabeam` is the Exabeam Query Language ([exabeam-1.0](../languages/exabeam-1.0.md), profile `search`), `google_secops` is a [YARA-L search](../languages/yara-l-1.0.md#text-forms), `datadog` is the Datadog search syntax ([datadog-1.0](../languages/datadog-1.0.md), profile `search`), `sentinel_one` is PowerQuery (an S1QL 2.0 initial filter and `| command` stages, [sentinel-one-1.0](../platforms/sentinel-one-1.0.md#query-validation); [s1ql-1.0](../languages/s1ql-1.0.md), profile `search`), `crowdstrike` is the CrowdStrike Query Language ([crowdstrike-1.0](../platforms/crowdstrike-1.0.md#query-language), profile `search`), `carbon_black_cloud` is Lucene as a process search in the Carbon Black dialect ([carbon-black-cloud-1.0](../platforms/carbon-black-cloud-1.0.md#query-language)), and no other system has a language in this revision. With `system: elastic`, an omitted `language` (or an empty one, YAML `null`) means the language is unknown and the query is not analysed, as before the field existed.

### Platform block (PlatformConfigBase)

Shared fields on every platform configuration:

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | boolean | no | `false` | Whether this platform block is active |
| `name` | string | no | `""` | Platform-specific rule name |
| `schema` | string | no | null | Platform schema ID, e.g. `platform::sentinel::1.0` |
| `status` | string | yes | none | Platform-specific deployment status, required on every platform block ([platforms](../platforms/index.md#shared-platform-block)) |
| `flags` | list[string] | no | null | Platform flags |
| `tenants` | list[string] | no | null | Target tenant identifiers |
| `contributors` | list[string] | no | null | Platform contributors |

### `configurations` (RuleConfigurations)

Typed optional blocks keyed by platform identifier:

| Key | Model | Schema ID | Spec |
|-----|-------|-----------|------|
| `sentinel` | SentinelConfig | `platform::sentinel::1.0` | [sentinel-1.0.md](../platforms/sentinel-1.0.md) |
| `microsoft_defender` | MicrosoftDefenderConfig | `platform::microsoft_defender::1.0` | [microsoft-defender-1.0.md](../platforms/microsoft-defender-1.0.md) |
| `splunk` | SplunkConfig | `platform::splunk::1.0` (default), `platform::splunk::2.0` | [splunk-1.0.md](../platforms/splunk-1.0.md), [splunk-2.0.md](../platforms/splunk-2.0.md) |
| `sentinel_one` | SentinelOneConfig | `platform::sentinel_one::1.0` | [sentinel-one-1.0.md](../platforms/sentinel-one-1.0.md) |
| `crowdstrike` | CrowdstrikeConfig | `platform::crowdstrike::1.0` | [crowdstrike-1.0.md](../platforms/crowdstrike-1.0.md) |
| `harfanglab` | HarfangLabConfig | `platform::harfanglab::1.0` | [harfanglab-1.0.md](../platforms/harfanglab-1.0.md) |
| `carbon_black_cloud` | CarbonBlackConfig | `platform::carbon_black_cloud::1.0` | [carbon-black-cloud-1.0.md](../platforms/carbon-black-cloud-1.0.md) |
| `elastic` | ElasticConfig | `platform::elastic::1.0` | [elastic-1.0.md](../platforms/elastic-1.0.md) |
| `sysdig` | SysdigConfig | `platform::sysdig::1.1` | [sysdig-1.1.md](../platforms/sysdig-1.1.md) (replaces [sysdig-1.0.md](../platforms/sysdig-1.0.md)) |
| `bitdefender` | BitdefenderConfig | `platform::bitdefender::1.0` | [bitdefender-1.0.md](../platforms/bitdefender-1.0.md) |
| `graylog` | GraylogConfig | `platform::graylog::1.0` | [graylog-1.0.md](../platforms/graylog-1.0.md) |
| `exabeam` | ExabeamConfig | `platform::exabeam::1.0` | [exabeam-1.0.md](../platforms/exabeam-1.0.md) |
| `google_secops` | GoogleSecopsConfig | `platform::google_secops::1.0` | [google-secops-1.0.md](../platforms/google-secops-1.0.md) |
| `datadog` | DatadogConfig | `platform::datadog::1.0` | [datadog-1.0.md](../platforms/datadog-1.0.md) |

Shared block fields and the capability matrix are in [platforms/index.md](../platforms/index.md). Each link above is the field contract for that block.

## Relationships

- [metadata.md](../metadata.md) — identity, schema routing, and `metadata.reviewed`
- [rule-2.0.md](rule-2.0.md): the next major revision, with the content in one `rule` block. No opentide release registers it yet. This revision stays valid and is not deprecated
- [rule-1.0.md](rule-1.0.md) — previous MDR revision; still valid; no `metadata.reviewed`
- [objective-1.0.md](objective-1.0.md) — linked via `detection_model` (the objective, or one of its signals)
- [objective-1.1.md](objective-1.1.md) — same link; `reuse` bindings add indirect coverage
- [deployment.md](../deployment.md) — `status` lifecycle and promotion
- [platforms/index.md](../platforms/index.md) — platform blocks and deploy/validate capabilities
- [validation.md](../validation.md) — schema, vocabulary, and query validation
- Vocabularies: `severity`, `alert_severity`, `att&ck`, deployment statuses

## Defaults & overrides

| Setting | Source | Override |
|---------|--------|----------|
| Default `status` | `STAGING` | Per-rule YAML |
| Status enum | `deployment.toml` | `.opentide/configurations/deployment.toml` |
| Platform defaults | bundled `platforms/*.toml` | `.opentide/configurations/platforms/` |
| Template description default | `schema.toml` | `.opentide/configurations/schema.toml` |

Vocabulary files are canonical in `vocabularies/` — not overridable. See [configuration.md](../configuration.md).

## Examples

```yaml
name: Sentinel KQL Rule
metadata:
  uuid: 00000000-0000-4000-8003-000000000101
  schema: rule::1.1
  version: 1
  created: "2026-01-01"
  modified: "2026-01-02"
  reviewed: "2026-09-01"                 # optional; omit when nobody has reviewed the rule
  tlp: clear
description: Detects credential access via suspicious process creation
status: STAGING
severity: High
techniques: [T1059]
detection_model: 00000000-0000-4000-8002-000000000001   # → objective UUID, or a signal UUID under one
response:
  alert_severity: High
configurations:
  sentinel:
    enabled: true
    name: Sentinel KQL Rule
    status: STAGING
    query: |
      SecurityEvent
      | where EventID == 4688
      | take 1
    scheduling:
      frequency: PT1H
      lookback: PT2H
    alert:
      title: Sentinel KQL Rule
      suppression: false
```

### Valid fixtures

| Fixture | Demonstrates |
|---------|--------------|
| [fixtures/valid/rule-1.1.yaml](../../fixtures/valid/rule-1.1.yaml) | `rule::1.1` with `metadata.reviewed` set |
| [fixtures/valid/rule-1.1-unreviewed.yaml](../../fixtures/valid/rule-1.1-unreviewed.yaml) | `rule::1.1` with `metadata.reviewed` omitted |
| [fixtures/valid/rule-1.1-imported-uuid.yaml](../../fixtures/valid/rule-1.1-imported-uuid.yaml) | A version 1 `metadata.uuid`, as a rule imported with its own id keeps it |
| [fixtures/valid/rule-1.1-search-language.yaml](../../fixtures/valid/rule-1.1-search-language.yaml) | Elastic ES\|QL and KQL hunts with `searches[].language`, and Splunk, CrowdStrike and Carbon Black Cloud hunts without it (`rule::1.1`; the field is the same on `rule::1.0`) |
| [fixtures/valid/rule-1.0.yaml](../../fixtures/valid/rule-1.0.yaml) | Previous revision, still valid |
| [fixtures/cross-object/rule-references-objective.yaml](../../fixtures/cross-object/rule-references-objective.yaml) | `detection_model` → objective UUID |
| [fixtures/cross-object/rule-references-signal.yaml](../../fixtures/cross-object/rule-references-signal.yaml) | `detection_model` → signal UUID |

### Invalid fixtures

| Fixture | Violation |
|---------|-----------|
| [fixtures/invalid/rule-reviewed-bad-date.yaml](../../fixtures/invalid/rule-reviewed-bad-date.yaml) | `metadata.reviewed` is not an ISO 8601 date or datetime |
| [fixtures/invalid/rule-1.0-reviewed.yaml](../../fixtures/invalid/rule-1.0-reviewed.yaml) | `metadata.reviewed` on `rule::1.0` |
| [fixtures/invalid/rule-missing-metadata.yaml](../../fixtures/invalid/rule-missing-metadata.yaml) | Missing required `metadata` |
| [fixtures/invalid/rule-unknown-schema.yaml](../../fixtures/invalid/rule-unknown-schema.yaml) | Unregistered `metadata.schema` |
| [fixtures/invalid/rule-bad-uuid.yaml](../../fixtures/invalid/rule-bad-uuid.yaml) | `metadata.uuid` that is not a UUID (a rule takes any version from 1 to 8, [metadata](../metadata.md)) |
| [fixtures/invalid/rule-nil-uuid.yaml](../../fixtures/invalid/rule-nil-uuid.yaml) | The nil UUID as `metadata.uuid` |
| [fixtures/invalid/rule-max-uuid.yaml](../../fixtures/invalid/rule-max-uuid.yaml) | The max UUID as `metadata.uuid` |
| [fixtures/invalid/rule-v9-uuid.yaml](../../fixtures/invalid/rule-v9-uuid.yaml) | A version 9 UUID as `metadata.uuid` |
| [fixtures/invalid/rule-search-language.yaml](../../fixtures/invalid/rule-search-language.yaml) | `searches[].language` outside the Elastic names, and set on `sentinel`, `crowdstrike` and `carbon_black_cloud` searches (`rule::1.0`) |

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.1 | 2026-12-23 | `configurations.splunk` takes `platform::splunk::2.0` beside 1.0 ([splunk-2.0.md](../platforms/splunk-2.0.md), [RFC 0030](../../rfcs/0030-splunk-2.0-saved-searches.md)). Additive: `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-12-23 | Relationships: [`rule::2.0`](rule-2.0.md) is specified. This revision is unchanged, stays normative and is not deprecated ([RFC 0012](../../rfcs/0012-rule-document-shape.md), [specifications#24](https://github.com/opentidehq/specifications/issues/24)). |
| 1.1 | 2026-12-23 | A `searches[]` entry with `system: sentinel_one` is checked offline, as [S1QL](../languages/s1ql-1.0.md) under the `search` profile ([opentidehq/opentide#4106](https://github.com/opentidehq/opentide/issues/4106)). Clarification, no field changes. `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-12-23 | A `searches[]` entry with `system: crowdstrike` is CQL ([crowdstrike-1.0](../platforms/crowdstrike-1.0.md#query-language) 1.6, [specifications#69](https://github.com/opentidehq/specifications/issues/69)), and one with `system: carbon_black_cloud` is Lucene, a process search ([carbon-black-cloud-1.0](../platforms/carbon-black-cloud-1.0.md#query-language) 1.9, [specifications#70](https://github.com/opentidehq/specifications/issues/70)), as opentide checks and runs them. Clarification, no field change: `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-12-22 | `metadata.uuid` is a UUID of any version from 1 to 8, never nil or max ([metadata](../metadata.md) 1.3, [opentidehq/opentide#4225](https://github.com/opentidehq/opentide/issues/4225)). Relaxes a requirement, no field change: `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-12-19 | A `searches[]` entry with `system: sentinel_one` is PowerQuery, the language of `opentide query --platform sentinel_one`; the rule queries of the SentinelOne block are [S1QL 2.0](../languages/s1ql-1.0.md) ([RFC 0035](../../rfcs/0035-sentinelone-s1ql-language.md), [specifications#67](https://github.com/opentidehq/specifications/issues/67)). Clarification, no field change: the frontmatter `version` is the schema revision and does not change, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-12-18 | Correction, no new contract: a platform block's `status` is required on every platform, as opentide has made it since [opentide#493](https://github.com/opentidehq/opentide/pull/493) and [RFC 0007](../../rfcs/0007-elastic-security-platform.md) §8 says; the configurations block row said optional ([specifications#50](https://github.com/opentidehq/specifications/issues/50)). `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-12-13 | `objective::1.1` is normative ([RFC 0011](../../rfcs/0011-signal-reuse.md) accepted). No field change. |
| 1.1 | 2026-12-13 | A write-back by drift fix is an edit: `metadata.modified` and `metadata.version` change as any edit's do ([drift](../drift.md#toward-the-repository), [RFC 0024](../../rfcs/0024-drift-detection.md)). The frontmatter `version` is the schema revision and does not change; `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-12-10 | `configurations.sysdig` is `platform::sysdig::1.1` ([sysdig-1.1.md](../platforms/sysdig-1.1.md), [RFC 0028](../../rfcs/0028-sysdig-live-tenant-corrections.md)): `policies` are Sysdig policy ids, and `source` is one of the Sysdig sources custom rules may use. A block that declares `platform::sysdig::1.0` is read under 1.1. `schema_id` unchanged. |
| 1.1 | 2026-12-04 | `configurations.datadog` (`DatadogConfig`, `platform::datadog::1.0`, [datadog-1.0.md](../platforms/datadog-1.0.md)) is added, and a `system: datadog` hunt is in the Datadog search syntax ([RFC 0022](../../rfcs/0022-datadog-cloud-siem-platform.md)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-11-25 | `configurations.microsoft_defender` (`MicrosoftDefenderConfig`, `platform::microsoft_defender::1.0`, [microsoft-defender-1.0.md](../platforms/microsoft-defender-1.0.md)) replaces `configurations.defender_for_endpoint`, which is removed and is now an unknown key ([RFC 0021](../../rfcs/0021-defender-graph-beta-detection-rules.md)). `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-11-12 | `configurations.exabeam` (`ExabeamConfig`, `platform::exabeam::1.0`, [exabeam-1.0.md](../platforms/exabeam-1.0.md)) is added, and a `system: exabeam` hunt is in the Exabeam Query Language ([RFC 0018](../../rfcs/0018-exabeam-platform.md)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-11-11 | `configurations.google_secops` (`GoogleSecopsConfig`, `platform::google_secops::1.0`, [google-secops-1.0.md](../platforms/google-secops-1.0.md)) is added ([RFC 0019](../../rfcs/0019-google-secops-yara-l.md)). A `response.procedure.searches[]` entry with `system: google_secops` is a YARA-L search ([yara-l-1.0](../languages/yara-l-1.0.md)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-11-11 | `configurations.graylog` (`GraylogConfig`, `platform::graylog::1.0`, [graylog-1.0.md](../platforms/graylog-1.0.md)) is added ([RFC 0017](../../rfcs/0017-graylog-platform.md)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-11-10 | `configurations.bitdefender` (`BitdefenderConfig`, `platform::bitdefender::1.0`, [bitdefender-1.0.md](../platforms/bitdefender-1.0.md)) is added ([RFC 0016](../../rfcs/0016-bitdefender-gravityzone-platform.md)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-11-02 | `configurations.sysdig` (`SysdigConfig`, `platform::sysdig::1.0`, [sysdig-1.0.md](../platforms/sysdig-1.0.md)) is added ([RFC 0014](../../rfcs/0014-sysdig-falco-platform.md)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-10-23 | Optional `response.procedure.searches[].language`: `kuery`, `lucene`, `eql`, or `esql` with `system: elastic`, and not set with any other system. Omitted means unknown, as before ([specifications#58](https://github.com/opentidehq/specifications/issues/58)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-10-19 | `techniques` is pinned to `att&ck::1.2` (ATT&CK 20.0). Additive: every `att&ck::1.1` technique still validates ([opentide#568](https://github.com/opentidehq/opentide/issues/568)). `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-10-19 | `configurations.elastic` (`ElasticConfig`, `platform::elastic::1.0`, [elastic-1.0.md](../platforms/elastic-1.0.md)) is added ([RFC 0007](../../rfcs/0007-elastic-security-platform.md)). Additive: every existing rule stays valid, and `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-10-19 | `detection_model` references an objective UUID or the UUID of any signal defined under an objective. Both are referenceable by design and implementations always accepted signal UUIDs; the earlier objective-only wording was wrong. |
| 1.1 | 2026-10-19 | `detection_model` may name `objective::1.0` or `objective::1.1`. Indirect coverage is derived ([RFC 0011](../../rfcs/0011-signal-reuse.md)). |
| 1.1 | 2026-10-07 | `techniques` is pinned to `att&ck::1.1`. `schema_id` stays `rule::1.1`. |
| 1.1 | 2026-09-30 | Optional `metadata.reviewed` ([RFC 0008](../../rfcs/0008-rule-reviewed-date.md)). `rule::1.0` remains normative. |
