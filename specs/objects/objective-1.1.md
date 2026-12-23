---
spec: objective
version: "1.1"
schema_id: objective::1.1
status: normative
supersedes: null
---

# Detection objective (DOM, `objective::1.1`)

## Summary

A detection objective defines what to detect: prioritized signals, composition strategy, and links to threat vectors. Schema identifier: `objective::1.1`.

Specified by [RFC 0011](../../rfcs/0011-signal-reuse.md), accepted 2026-12-13. opentide implements it in [opentide#587](https://github.com/opentidehq/opentide/issues/587) and [#588](https://github.com/opentidehq/opentide/issues/588).

`objective::1.1` is the same objective as [`objective::1.0`](objective-1.0.md), plus one signal shape: a binding that reuses a signal defined on another objective already in the repository. `objective::1.0` stays normative for definition-only objectives. It is not deprecated. A binding is valid only on this schema.

## Requirements

- The document MUST declare `metadata.schema: objective::1.1`.
- `name` MUST be present. A top-level `composition` is not a key of this schema: it is an unknown key, and the composition is `objective.composition`.
- `objective` body MUST include at least one `signals` entry.
- Each signal entry MUST be exactly one of: a definition, or a binding.
- A definition MUST have `name`, `uuid`, `description`, `severity`, `methodology`, `entities`, and `data`. Its `uuid` MUST be a UUIDv4 (`invalid_uuid`, the `uuid-format` check; `objective::1.0` does not check a definition's `uuid`).
- `entities` values MUST be stage-scoped as `<stage>::<key>` — `Host::Process`, not `Process` (see [RFC 0005](../../rfcs/0005-scoped-signal-entities.md)).
- `metadata.reviewed` is not defined on this schema and MUST be rejected ([metadata.md](../metadata.md)).
- A binding MUST be `reuse` set to the UUIDv4 of a signal definition in the workspace signal library (`invalid_uuid`, the `uuid-format` check, when it is not a UUIDv4), and MUST NOT include any definition field (`name`, `uuid`, `description`, `severity`, `methodology`, `entities`, `data`, `effort`, `detectors`, `examples`, `parent`): `signal_entry_mixed`. Any other key is the model's unknown-key error, and no later code is reported for that entry (a definition field beside it makes it `signal_entry_mixed`). An entry with neither `reuse` nor any definition field is `signal_entry_mixed`.
- A binding on a document whose `metadata.schema` is `objective::1.0` is invalid (`binding_requires_1_1`). The 1.0 missing-field errors for that entry MUST NOT be reported beside it.
- `objective.threats` entries MUST reference valid threat UUIDs when cross-validation is enabled.
- `references` MAY be omitted.
- The signal library is the signal **definitions** in the workspace object index (committed objective YAML, or an inflight shard that wins) that are the first occurrence of their UUID in index order: each mapping with a `uuid` and no `reuse` under `objective.signals` of an indexed objective, or under `objective.requirements` of an [`objective::2.0`](objective-2.0.md) one, whether or not that objective validates. An objective whose file does not parse contributes nothing. A binding whose `reuse` value is not a definition in that library is `invalid_ref`, whether the UUID is found nowhere or its first occurrence is an objective, a rule or a threat.
- **Index order** is families in the order `threat`, `objective`, `rule`; inside a family, workspace paths in byte order; inside a file, `metadata.uuid` and then each definition in list order. A winning inflight shard takes the place of the document it replaces; a shard that adds an object comes after its family's committed objects.
- Each definition UUID MUST have exactly one owning objective: the objective whose `signals[]` contains that definition. A definition UUID is an identifier like `metadata.uuid`: each identifier MUST be used once in the workspace (`duplicate_id`, the `id-uniqueness` check), reported on every occurrence after the first in index order, at `objective.signals[i].uuid` or `metadata.uuid`. The index MUST NOT keep last-writer-wins: a UUID resolves to its first occurrence, and a definition is in the library only when it is that first occurrence. A later definition adds nothing to its objective's effective signals and does not make it an owner.
- A binding whose UUID is the `uuid` of a definition entry of the same objective is `self_signal`, whoever owns that UUID. A binding whose UUID an earlier binding of the same objective already named, and resolved, is `duplicate_signal`.
- Every UUID comparison MUST ignore case: identity and `duplicate_id`, references and bindings. Only ASCII letters fold, and a value MUST NOT be trimmed: a UUID with blanks around it (a quoted scalar) names nothing. Authors SHOULD write the canonical lowercase form.
- A binding entry gets at most one code, the first that applies in this order: `binding_requires_1_1`, `signal_entry_mixed`, `invalid_uuid`, `invalid_ref`, `self_signal`, `duplicate_signal`, `signal_tlp` ([validation.md](../validation.md#signal-bindings)). A definition's codes (`duplicate_id` and `invalid_uuid` on its `uuid`, `invalid_ref` on its `parent`) are independent of each other. Every code is an error. Paths are written `objective.signals[i].reuse`, positions counted from 0. `invalid_uuid` comes from the `uuid-format` check and MUST NOT be reported on the `reuse` value of an entry with an earlier code; `--check` changes which codes are reported, never which code an entry gets.
- `effective_signals(objective)` is the ordered list of library UUIDs its entries name: each definition entry that is the library definition of its `uuid`, and each `reuse` value that resolves, in list order, each UUID once. A binding on `objective::1.0`, or mixed with definition fields, adds nothing. A binding that resolves counts whatever code it gets (`self_signal`, `duplicate_signal`, `signal_tlp`).
- TLP rank, least restrictive first, is `clear` < `green` < `amber` < `amber+strict` < `red`. A binding is valid when the consumer's `metadata.tlp` is the same rank as the owner's or stricter. A less restrictive consumer is `signal_tlp`. The check reads the two objectives' `metadata.tlp`, not `sharing.toml`. When either is not a `tlp` vocabulary value, `signal_tlp` is not reported (the vocabulary error is).
- The index record for a definition MUST keep authored `parent` (a parent signal UUID, or absent) and MUST record the owning objective UUID separately as `owner`. Ingest MUST NOT write the objective UUID into `parent`. Relation walks use `owner` for the objective → signal hop.
- `parent`, when set on an `objective::1.1` definition, MUST be a definition in the signal library (`invalid_ref`) and SHOULD name a signal in the same objective's effective set (no code is reported when it does not). It does not bind a signal and it does not change coverage. `objective::1.0` does not check `parent`.
- Bindings are resolved against the full workspace index, also in a narrow run (`--file`, `--uuid`, `--type`). A binding's codes are reported on the consumer. A binding to a definition a winning inflight shard adds resolves; to a definition a winning shard removes is `invalid_ref`.
- A rule's `detection_model` is **direct** coverage of one objective (`objective::1.0` or `objective::1.1`), or of one signal and through it of that signal's owning objective. Let S be `effective_signals` of that objective (or, for a signal reference, that signal alone). The rule also **indirectly** covers every other objective that includes at least one signal in S. Reason `owns` when that objective owns at least one signal in S. Reason `shares` when it owns none and includes at least one. Each indirect objective has one reason; its via-signals are `S ∩ effective_signals` of that objective, in ascending UUID order. A `detection_model` resolves to its first occurrence in index order. Indirect coverage is partial: the shared signals only, not the other objective's full composition. Reports MUST label it partial and MUST list the via-signal UUIDs and the reason.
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
| `objective` | ObjectiveBody | yes | — | Detection objective body |
| `references` | ObjectReferences | no | null | External and internal references |

### `objective.composition` (ObjectiveComposition)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `strategy` | string | yes | Detection composition strategy vocabulary |
| `description` | string | yes | How signals compose |

### `objective` (ObjectiveBody)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `priority` | string | yes | — | Priority level |
| `type` | string | yes | — | Detection type vocabulary |
| `description` | string | yes | — | Objective narrative |
| `signals` | list[Definition \| Binding] | yes | — | Detection signals (min 1) |
| `composition` | ObjectiveComposition | yes | — | Composition strategy and description |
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
- [objective-2.0.md](objective-2.0.md): the next revision, not final yet, which calls these entries requirements. One library holds both
- [rule-2.0.md](rule-2.0.md#what-the-rule-implements): `rule.requirements` lists several objectives and signals. S is their union, every objective reached is direct, and the rest of the coverage walk here is unchanged.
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
| 1.1 | 2026-12-23 | The newest revision an objective can use: [objective-2.0](objective-2.0.md) is not final ([specifications#312](https://github.com/opentidehq/specifications/issues/312)), so it does not supersede this one. No field change. |
| 1.1 | 2026-12-23 | Superseded by [objective-2.0](objective-2.0.md), not deprecated. The signal library also holds the requirement definitions of `objective::2.0` documents, so a binding may name one. No field change. |
| 1.1 | 2026-12-23 | Relationships: [`rule::2.0`](rule-2.0.md) lists several entries in `rule.signals`. No change of this revision ([RFC 0012](../../rfcs/0012-rule-document-shape.md), [specifications#24](https://github.com/opentidehq/specifications/issues/24)). |
| 1.1 | 2026-12-19 | Clarified: a UUID comparison folds ASCII case only and never trims; a padded reference or binding names nothing ([opentide#4071](https://github.com/opentidehq/opentide/issues/4071)). No field change. |
| 1.1 | 2026-12-13 | Normative: [RFC 0011](../../rfcs/0011-signal-reuse.md) accepted. A dangling binding is `invalid_ref` and a repeated identifier is `duplicate_id` at `objective.signals[i].uuid` or `metadata.uuid` (the draft's `unresolved_signal` and `duplicate_signal_uuid` never shipped). Index order; `self_signal` means the objective also defines the UUID. One code per binding entry, in a fixed order; a definition's codes are independent; every UUID comparison ignores case; on 1.1 a definition's `uuid` must be UUIDv4 and its `parent` must be in the library; narrow and inflight resolution; editor and migration requirements. The library is the first occurrence of each definition UUID; a later duplicate adds nothing. No top-level `composition`. Workspace fixtures [fixtures/cross-object/signal-reuse/](../../fixtures/cross-object/signal-reuse/). |
| 1.1 | 2026-11-02 | `signals[].data.logsources` names log sources as [visibility.md](../visibility.md#signal-references) defines them: a log source's name is its dataset. No field change. |
| 1.1 | 2026-10-19 | Draft. `mitre_attack` is pinned to `att&ck::1.2` (ATT&CK 20.0), as in `objective::1.0` ([opentide#568](https://github.com/opentidehq/opentide/issues/568)). |
| 1.1 | 2026-10-19 | Draft. Signal binding `reuse` ([RFC 0011](../../rfcs/0011-signal-reuse.md)). Field tables copy `objective::1.0` as of 2026-10-19 (`mitre_attack`, `alert_severity::1.0`, stage-scoped `entities`, `visibility.toml` log sources, integer `effort` with no pin). `objective::1.0` remains normative for definitions only. |
