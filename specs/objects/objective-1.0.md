---
spec: objective
version: "1.0"
schema_id: objective::1.0
status: normative
supersedes: null
---

# Detection objective (DOM)

## Summary

A detection objective defines what to detect: prioritized signals, composition strategy, and links to threat vectors. Schema identifier: `objective::1.0`.

## Requirements

- The document MUST declare `metadata.schema: objective::1.0`.
- `name` and top-level `composition` MUST be present.
- `objective` body MUST include at least one `signals` entry.
- Each signal MUST have `name`, `uuid`, `description`, `severity`, `methodology`, `entities`, and `data`.
- `entities` values MUST be stage-scoped as `<stage>::<key>` — `Host::Process`, not `Process` — because the same key name is defined under more than one stage (see [RFC 0005](../../rfcs/0005-scoped-signal-entities.md)).
- A signal binding (`reuse`) is not valid on this schema. Bindings require [`objective::1.1`](objective-1.1.md) (`binding_requires_1_1`).
- `objective.composition` MUST mirror the top-level `composition` strategy and description.
- `objective.threats` entries MUST reference valid threat UUIDs when cross-validation is enabled.
- `references` MAY be omitted.

## Definition

### Top level (DetectionObjective)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Objective display name |
| `metadata` | ObjectMetadata | yes | — | See [metadata.md](../metadata.md) |
| `composition` | ObjectiveComposition | yes | — | Top-level composition block |
| `objective` | ObjectiveBody | yes | — | Detection objective body |
| `references` | ObjectReferences | no | null | External and internal references |

### `composition` / `objective.composition` (ObjectiveComposition)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `strategy` | string | yes | Detection composition strategy vocabulary |
| `description` | string | yes | How signals compose |

<Callout type="info">
**Why composition appears twice.** The strategy is declared at the top level (`composition`) so it is visible without descending into the objective body, and mirrored inside `objective.composition` where the signals it governs live. The two blocks MUST carry the same `strategy` and `description`. Author both with identical values.
</Callout>

### `objective` (ObjectiveBody)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `priority` | string | yes | — | Priority level |
| `type` | string | yes | — | Detection type vocabulary |
| `description` | string | yes | — | Objective narrative |
| `signals` | list[DetectionSignal] | yes | — | Detection signals (min 1) |
| `composition` | ObjectiveComposition | yes | — | Nested composition (same semantics as top-level) |
| `investment` | string | no | null | Investment level |
| `threats` | list[string] | no | null | Threat vector UUIDs |
| `mitre_attack` | list[string] | no | null | ATT&CK technique ids (`att&ck::1.2`) |

### `signals[]` (DetectionSignal)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Signal name |
| `uuid` | string | yes | — | Signal UUID |
| `description` | string | yes | — | Signal description |
| `severity` | string | yes | — | Alert severity vocabulary (`alert_severity::1.0`) |
| `data` | SignalData | yes | — | Data availability and requirements |
| `methodology` | string | yes | — | Detection methodology vocabulary |
| `entities` | list[string] | yes | — | Signal entity vocabulary values, stage-scoped (`signal.entities::1.0`; e.g. `Host::Process`, `Cloud::Account`) |
| `effort` | integer | no | null | Implementation effort of the signal, a score from `1` (lowest) to `10` (highest). Values SHOULD be within that range. Not a vocabulary term. |
| `detectors` | list[ExternalDetector] | no | null | External detector references |
| `examples` | list[DetectionExample] | no | null | Example queries |
| `parent` | string | no | null | Parent signal UUID |

### `data` (SignalData)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `availability` | string | yes | Data availability level |
| `requirements` | string | yes | Data source requirements |
| `logsources` | list[string] | no | Log sources from the workspace `visibility.toml` ([visibility.md](../visibility.md#signal-references)): `<name>`, `<system>::<name>` or `<system>::<tenant>::<name>`. A log source's name is its dataset. |

### `detectors[]` (ExternalDetector)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Detector name |
| `technology` | string | yes | Technology identifier |
| `description` | string | yes | Detector description |
| `link` | string | no | Reference URL |

### `examples[]` (DetectionExample)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `description` | string | yes | Example description |
| `link` | string | yes | Example URL |
| `language` | string | no | Query language |
| `query` | string | no | Example query text |

## Relationships

- [metadata.md](../metadata.md) — shared metadata
- [threat-1.0.md](threat-1.0.md) — referenced by `objective.threats`
- [rule-1.0.md](rule-1.0.md) — rules reference an objective, or a signal defined under it, via `detection_model`
- [objective-1.1.md](objective-1.1.md) — same object, plus a `reuse` binding. This schema stays normative for definition-only objectives.
- Vocabularies: `detection.composition`, `detection.types`, `detection.methodology`, `signal.entities`, `alert_severity`, `att&ck`

## Defaults & overrides

No object-level configuration overrides. See [configuration.md](../configuration.md).

## Examples

```yaml
name: Credential Access Objective
metadata:
  uuid: 00000000-0000-4000-8002-000000000001
  schema: objective::1.0
  version: 1
  tlp: clear
composition:                          # top-level: mirrors objective.composition
  strategy: synergetic
  description: Compose signals for credential access detection
objective:
  priority: High
  type: Threat
  description: Detect credential access techniques
  composition:                        # same strategy + description as above
    strategy: synergetic
    description: Compose signals for credential access detection
  threats:
    - 00000000-0000-4000-8001-000000000001   # → threat UUID
  signals:
    - name: Suspicious logon signal
      uuid: 00000000-0000-4000-8099-000000000001
      description: Suspicious authentication activity
      severity: Medium
      methodology: analytics
      entities: [Host::Hostname]          # stage-scoped: <stage>::<key>
      data:
        availability: Complete
        requirements: Security event logs
```

- Valid: [fixtures/valid/objective-1.0.yaml](../../fixtures/valid/objective-1.0.yaml)
- Valid, with a signal `effort` score: [fixtures/valid/objective-1.0-effort.yaml](../../fixtures/valid/objective-1.0-effort.yaml)
- Invalid, `effort` as a string: [fixtures/invalid/objective-effort-string.yaml](../../fixtures/invalid/objective-effort-string.yaml)
- Invalid (no signals): [fixtures/invalid/objective-no-signals.yaml](../../fixtures/invalid/objective-no-signals.yaml)
- Cross-reference: [fixtures/cross-object/rule-references-objective.yaml](../../fixtures/cross-object/rule-references-objective.yaml)

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-13 | `objective::1.1` is normative ([RFC 0011](../../rfcs/0011-signal-reuse.md) accepted); the relationship pointer no longer calls it a draft. No field change. A 1.0 document's `parent` is still not checked. |
| 1.0 | 2026-11-02 | `signals[].data.logsources` names log sources as [visibility.md](../visibility.md#signal-references) defines them: a log source's name is its dataset. No field change. |
| 1.0 | 2026-10-19 | `mitre_attack` is pinned to `att&ck::1.2` (ATT&CK 20.0). Additive: every `att&ck::1.1` technique still validates ([opentide#568](https://github.com/opentidehq/opentide/issues/568)). `schema_id` stays `objective::1.0`. |
| 1.0 | 2026-10-19 | Signal bindings are [`objective::1.1`](objective-1.1.md) ([RFC 0011](../../rfcs/0011-signal-reuse.md)). Field tables unchanged. |
| 1.0 | 2026-10-19 | `signals[].effort` is an integer implementation-effort score (1–10) and is not pinned to the `efforts` vocabulary, whose four named categories no integer could match ([specifications#42](https://github.com/opentidehq/specifications/issues/42)). `schema_id` stays `objective::1.0`. |
| 1.0 | 2026-10-06 | Technique list key is `mitre_attack`, pinned to `att&ck::1.1`. Signal `severity` uses `alert_severity::1.0`. `signals[].data.logsources` names workspace `visibility.toml` entries. `schema_id` stays `objective::1.0`. |
| 1.0 | 2026-06-25 | Initial spec from opentide `models/objective.py` |
