---
spec: objective
version: "1.1"
schema_id: objective::1.1
status: normative
supersedes: null
---

# Detection objective (DOM)

## Summary

A detection objective defines what to detect: prioritized signals, composition strategy, and links to threat vectors. Schema identifier: `objective::1.1`.

Specified by [RFC 0011](../../rfcs/0011-signal-reuse.md), accepted 2026-12-13. opentide implements it in [opentide#587](https://github.com/opentidehq/opentide/issues/587) and [#588](https://github.com/opentidehq/opentide/issues/588).

`objective::1.1` is the same objective as [`objective::1.0`](objective-1.0.md), plus one signal shape: a binding that reuses a signal defined on another objective already in the repository. `objective::1.0` stays normative for definition-only objectives. It is not deprecated. A binding is valid only on this schema.

## Requirements

- The document MUST declare `metadata.schema: objective::1.1`.
- `name` and top-level `composition` MUST be present.
- `objective` body MUST include at least one `signals` entry.
- Each signal entry MUST be exactly one of: a definition, or a binding.
- A definition MUST have `name`, `uuid`, `description`, `severity`, `methodology`, `entities`, and `data`.
- `entities` values MUST be stage-scoped as `<stage>::<key>` — `Host::Process`, not `Process` (see [RFC 0005](../../rfcs/0005-scoped-signal-entities.md)).
- `metadata.reviewed` is not defined on this schema and MUST be rejected ([metadata.md](../metadata.md)).
- A binding MUST be `reuse` set to the UUIDv4 of a signal definition in the workspace signal library (`invalid_uuid` when it is not a UUIDv4), and MUST NOT include any definition field (`name`, `uuid`, `description`, `severity`, `methodology`, `entities`, `data`, `effort`, `detectors`, `examples`, `parent`): `signal_entry_mixed`.
- A binding on a document whose `metadata.schema` is `objective::1.0` is invalid (`binding_requires_1_1`). The 1.0 missing-field errors for that entry MUST NOT be reported beside it.
- `objective.composition` MUST mirror the top-level `composition` strategy and description.
- `objective.threats` entries MUST reference valid threat UUIDs when cross-validation is enabled.
- `references` MAY be omitted.
- The signal library is every signal **definition** in the workspace object index (committed objective YAML, or an inflight shard that wins). A binding whose `reuse` value is not a definition in that library is `invalid_ref`, whether the UUID is found nowhere or names an objective, a rule or a threat.
- Each definition UUID MUST have exactly one owning objective: the objective whose `signals[]` contains that definition. A definition UUID is an identifier: two definitions with the same UUID, or a definition UUID equal to an object's `metadata.uuid`, are `duplicate_id` (the `id-uniqueness` check), reported on every occurrence after the first in index order (workspace paths in byte order). The index MUST NOT keep last-writer-wins: the first occurrence is the owner.
- A binding of a definition this objective owns is `self_signal`. A binding of a UUID that an earlier binding already put in this objective's effective list is `duplicate_signal`.
- UUIDs MUST be compared without regard to case. Authors SHOULD write the canonical lowercase form.
- An entry gets at most one code, the first that applies in this order: `binding_requires_1_1`, `signal_entry_mixed`, `invalid_uuid`, `invalid_ref`, `self_signal`, `duplicate_signal`, `signal_tlp` ([validation.md](../validation.md#signal-bindings)). Every code is an error.
- `effective_signals(objective)` is the ordered list of signal UUIDs on that objective: each definition's `uuid`, and each `reuse` value that resolves, in list order, each UUID once.
- TLP rank, least restrictive first, is `clear` < `green` < `amber` < `amber+strict` < `red`. A binding is valid when the consumer's `metadata.tlp` is the same rank as the owner's or stricter. A less restrictive consumer is `signal_tlp`. The check reads the two objectives' `metadata.tlp`, not `sharing.toml`.
- The index record for a definition MUST keep authored `parent` (a parent signal UUID, or absent) and MUST record the owning objective UUID separately as `owner`. Ingest MUST NOT write the objective UUID into `parent`. Relation walks use `owner` for the objective → signal hop.
- `parent`, when set on a definition, MUST be a definition in the signal library (`invalid_ref`) and SHOULD name a signal in the same objective's effective set (no code is reported when it does not). It does not bind a signal and it does not change coverage. `objective::1.0` does not check `parent`.
- Bindings are resolved against the full workspace index, also in a narrow run (`--file`, `--uuid`, `--type`). A binding's codes are reported on the consumer. A binding to a definition a winning inflight shard adds resolves; to a definition a winning shard removes is `invalid_ref`.
- A rule's `detection_model` is **direct** coverage of one objective (`objective::1.0` or `objective::1.1`), or of one signal and through it of that signal's owning objective. Let S be `effective_signals` of that objective (or, for a signal reference, that signal alone). The rule also **indirectly** covers every other objective that includes at least one signal in S. Reason `owns` when that objective owns at least one signal in S. Reason `shares` when it owns none and includes at least one. Each indirect objective has one reason; its via-signals are `S ∩ effective_signals` of that objective. Indirect coverage is partial: the shared signals only, not the other objective's full composition. Reports MUST label it partial and MUST list the via-signal UUIDs and the reason.
- The coverage walk stops at S. A signal bound by an intermediate objective is covered only when that signal is itself in S.
- `techniques` resolved for a rule come from the direct objective and that objective's threats. Indirect threats appear in coverage output. Their technique ids are not copied onto the rule.
- A resolved binding counts toward the minimum of one signal. An unresolved binding does not, and is still an error. When every entry is a failing binding, only the bindings' codes are reported.
- An editor SHOULD complete `reuse` from the live workspace index, show a signal's definition and owning objective on hover over any signal UUID, go to the definition from a signal UUID, and list bindings, `parent` references and rules among a definition's references.
- A forward migration from `objective::1.0` MUST rewrite only `metadata.schema`, keeping every definition and the order of the entries.

## Definition

### Top level (DetectionObjective)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Objective display name |
| `metadata` | ObjectMetadata | yes | — | See [metadata.md](../metadata.md). `metadata.schema` is `objective::1.1`. |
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
| `signals` | list[Definition \| Binding] | yes | — | Detection signals (min 1) |
| `composition` | ObjectiveComposition | yes | — | Nested composition (same semantics as top-level) |
| `investment` | string | no | null | Investment level |
| `threats` | list[string] | no | null | Threat vector UUIDs |
| `mitre_attack` | list[string] | no | null | ATT&CK technique ids (`att&ck::1.2`) |

List order is composition order. Definitions and bindings may interleave. The composition strategy applies to the full effective list. The owning objective's composition does not change.

### `signals[]` definition (DetectionSignal)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Signal name |
| `uuid` | string | yes | — | Signal UUID. Library key. |
| `description` | string | yes | — | Signal description |
| `severity` | string | yes | — | Alert severity vocabulary (`alert_severity::1.0`) |
| `data` | SignalData | yes | — | Data availability and requirements |
| `methodology` | string | yes | — | Detection methodology vocabulary |
| `entities` | list[string] | yes | — | Signal entity vocabulary values, stage-scoped (`signal.entities::1.0`; e.g. `Host::Process`, `Cloud::Account`) |
| `effort` | integer | no | null | Implementation effort of the signal, a score from `1` (lowest) to `10` (highest). Values SHOULD be within that range. Not a vocabulary term. |
| `detectors` | list[ExternalDetector] | no | null | External detector references |
| `examples` | list[DetectionExample] | no | null | Example queries |
| `parent` | string | no | null | Parent signal UUID |

### `signals[]` binding (SignalBinding)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `reuse` | string (UUIDv4) | yes | — | Signal UUID of a definition in the workspace library |

A binding has no local name, description, severity, or data. Those values are read from the definition. The binding does not allocate a UUID and does not insert a second library row.

Completion of `reuse` uses the `signal` model vocabulary ([metaschema-keywords.md](../metaschema-keywords.md)): entry id is the definition UUID, display name is `{owning objective name}::{signal name}`, and `tide.object.parent` is the owning objective UUID. The `objective::1.0` schema does not offer this key. The `objective` vocabulary used by `detection_model` is unchanged: it lists objectives and every signal defined under them, since a rule may reference either.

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

- [objective-1.0.md](objective-1.0.md) — definition-only objectives. A 1.0 definition is a valid 1.1 definition. Moving a definition-only objective to 1.1 rewrites `metadata.schema` only.
- [metadata.md](../metadata.md) — shared metadata. `metadata.version` is the instance content version and does not select this schema.
- [threat-1.0.md](threat-1.0.md) — referenced by `objective.threats`. Indirect coverage surfaces those threats as partial, via the shared signals.
- [rule-1.0.md](rule-1.0.md) — `detection_model` is the direct objective, or a signal and its owning objective. Indirect objectives are derived from `reuse`.
- [validation.md](../validation.md) — binding codes
- [sharing/misp-1.0.md](../sharing/misp-1.0.md) — `opentide-relation` includes the owner UUID of each bound signal
- Vocabularies: `detection.composition`, `detection.types`, `detection.methodology`, `signal.entities`, `alert_severity`, `att&ck`, `tlp`. The `signal` completion set is a model vocabulary, not a file under `vocabularies/`.

## Defaults & overrides

No object-level configuration overrides. See [configuration.md](../configuration.md).

Vocabulary pins for this schema match `objective::1.0`. See [schemas/pins/objective.toml](../../schemas/pins/objective.toml).

## Examples

A definition-only `objective::1.1` document is the `objective::1.0` shape with the schema id changed. See [fixtures/valid/objective-1.1.yaml](../../fixtures/valid/objective-1.1.yaml).

A binding, after the owner is in the repository. The owner may stay on `objective::1.0`. Completion inserts the signal UUID. The label beside it is `Credential Access Objective::Suspicious logon signal`.

```yaml
name: Lateral Movement Objective
metadata:
  uuid: 00000000-0000-4000-8002-000000000002
  schema: objective::1.1
  version: 1
  tlp: amber
composition:
  strategy: synergetic
  description: Compose movement signals with the shared logon signal
objective:
  priority: High
  type: Threat
  description: Detect lateral movement that reuses credential-access evidence
  composition:
    strategy: synergetic
    description: Compose movement signals with the shared logon signal
  threats:
    - 00000000-0000-4000-8001-000000000003
  signals:
    - reuse: 00000000-0000-4000-8099-000000000001   # definition on another objective
    - name: Remote service logon
      uuid: 00000000-0000-4000-8099-000000000002
      description: A new service logon on a second host
      severity: High
      methodology: analytics
      entities: [Host::Hostname]
      data:
        availability: Complete
        requirements: Security event logs
```

A rule with `detection_model` pointing at this objective covers it directly, and covers the owner of `…8099…0001` indirectly with reason `owns`. A rule whose `detection_model` is that owner covers this objective indirectly with reason `shares`, via that signal only.

- Valid binding: [fixtures/cross-object/objective-reuses-signal.yaml](../../fixtures/cross-object/objective-reuses-signal.yaml)
- Valid definition-only 1.1: [fixtures/valid/objective-1.1.yaml](../../fixtures/valid/objective-1.1.yaml)
- Invalid (`reuse` plus `name`): [fixtures/invalid/objective-signal-entry-mixed.yaml](../../fixtures/invalid/objective-signal-entry-mixed.yaml)
- Invalid (`reuse` is not a UUIDv4): [fixtures/invalid/objective-signal-bad-uuid.yaml](../../fixtures/invalid/objective-signal-bad-uuid.yaml)
- Invalid (binding on 1.0): [fixtures/invalid/objective-1.0-signal-binding.yaml](../../fixtures/invalid/objective-1.0-signal-binding.yaml)
- Two workspaces with hand-written expected codes, coverage and MISP relations: [fixtures/cross-object/signal-reuse/](../../fixtures/cross-object/signal-reuse/)

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.1 | 2026-12-13 | Normative: [RFC 0011](../../rfcs/0011-signal-reuse.md) accepted. A dangling binding is `invalid_ref` and a repeated definition UUID is `duplicate_id` (the draft's `unresolved_signal` and `duplicate_signal_uuid` never shipped). One code per entry, in a fixed order; UUIDs compare without regard to case; `parent` on 1.1 must be in the library; narrow and inflight resolution; editor and migration requirements. Workspace fixtures [fixtures/cross-object/signal-reuse/](../../fixtures/cross-object/signal-reuse/). |
| 1.1 | 2026-11-02 | `signals[].data.logsources` names log sources as [visibility.md](../visibility.md#signal-references) defines them: a log source's name is its dataset. No field change. |
| 1.1 | 2026-10-19 | Draft. `mitre_attack` is pinned to `att&ck::1.2` (ATT&CK 20.0), as in `objective::1.0` ([opentide#568](https://github.com/opentidehq/opentide/issues/568)). |
| 1.1 | 2026-10-19 | Draft. Signal binding `reuse` ([RFC 0011](../../rfcs/0011-signal-reuse.md)). Field tables copy `objective::1.0` as of 2026-10-19 (`mitre_attack`, `alert_severity::1.0`, stage-scoped `entities`, `visibility.toml` log sources, integer `effort` with no pin). `objective::1.0` remains normative for definitions only. |
