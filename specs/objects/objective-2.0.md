---
spec: objective
version: "2.0"
schema_id: objective::2.0
status: draft
supersedes: null
---

# Detection objective (DOM, `objective::2.0`)

## Summary

A detection objective defines what to detect: prioritized requirements, a composition strategy, and links to threat vectors. Schema identifier: `objective::2.0`.

A **requirement** is something to build: one detection the objective needs, with the data it takes and the way it works. A **signal** is what comes out: the alert that a rule raises once the requirement is built. `objective::1.x` calls both a signal. This revision names the entry a requirement, and keeps `signal` for the part that describes its alerts:

| `objective::1.x` | `objective::2.0` |
|---|---|
| `objective.signals[]` | `objective.requirements[]` |
| `signals[].severity`, `signals[].entities` | `requirements[].signal.severity`, `requirements[].signal.entities` |
| `signals[].data.requirements` | `requirements[].data.description` |

Nothing else changes: UUIDs, `reuse`, `parent`, the composition and coverage work as on [`objective::1.1`](objective-1.1.md), and the two revisions reuse each other's entries. [objective-1.0](objective-1.0.md) and [objective-1.1](objective-1.1.md) stay normative and are not deprecated: an objective moves by an explicit [migration](#migration). The rename was decided with [RFC 0040](../../rfcs/0040-query-contracts.md#unresolved-questions), whose contracts prove that a rule meets a requirement.

<Callout type="warning">
**This revision is a draft.** More changes to the objective model are wanted in the same major revision ([specifications#312](https://github.com/opentidehq/specifications/issues/312)), so fields may still be added, moved or removed. An implementation MUST NOT register `objective::2.0` while this spec is a draft: a released opentide refuses a file that declares it (`unknown_schema`). Write objectives on [`objective::1.1`](objective-1.1.md).

What stays, because the accepted [`rule::2.0`](rule-2.0.md) relies on it: an entry is a requirement, listed under `objective.requirements`; it keeps the UUID it had as a signal; and `reuse` and coverage keep their meaning.
</Callout>

## Requirements

- The document MUST declare `metadata.schema: objective::2.0`.
- `name` MUST be present. A top-level `composition` is not a key of this schema: it is an unknown key, and the composition is `objective.composition`.
- `objective` body MUST include at least one `requirements` entry.
- Each requirement entry MUST be exactly one of: a definition, or a binding.
- A definition MUST have `name`, `uuid`, `description`, `methodology`, `data`, and `signal`, and `signal` MUST have `severity` and `entities`. Its `uuid` MUST be a UUIDv4 (`invalid_uuid`, the `uuid-format` check).
- A key of an earlier revision (`objective.signals`, `severity` or `entities` directly on an entry, `data.requirements`) MUST be rejected as an unknown key. The message SHOULD name its new place.
- `signal.entities` values MUST be stage-scoped as `<stage>::<key>` — `Host::Process`, not `Process` (see [RFC 0005](../../rfcs/0005-scoped-signal-entities.md)).
- `metadata.reviewed` is not defined on this schema and MUST be rejected ([metadata.md](../metadata.md)).
- A binding MUST be `reuse` set to the UUIDv4 of a requirement definition in the workspace requirement library (`invalid_uuid`, the `uuid-format` check, when it is not a UUIDv4), and MUST NOT include any definition field (`name`, `uuid`, `description`, `methodology`, `data`, `signal`, `effort`, `detectors`, `examples`, `parent`): `requirement_entry_mixed`. Any other key is the model's unknown-key error, and no later code is reported for that entry (a definition field beside it makes it `requirement_entry_mixed`). An entry with neither `reuse` nor any definition field is `requirement_entry_mixed`.
- `objective.threats` entries MUST reference valid threat UUIDs when cross-validation is enabled.
- `references` MAY be omitted.
- The requirement library is the requirement **definitions** of every live revision in the workspace object index (committed objective YAML, or an inflight shard that wins) that are the first occurrence of their UUID in index order: each mapping with a `uuid` and no `reuse` under `objective.requirements`, or under `objective.signals` of an `objective::1.x` document, whether or not that objective validates. An objective whose file does not parse contributes nothing. A binding whose `reuse` value is not a definition in that library is `invalid_ref`, whether the UUID is found nowhere or its first occurrence is an objective, a rule or a threat.
- **Index order** is families in the order `threat`, `objective`, `rule`; inside a family, workspace paths in byte order; inside a file, `metadata.uuid` and then each definition in list order. A winning inflight shard takes the place of the document it replaces; a shard that adds an object comes after its family's committed objects.
- Each definition UUID MUST have exactly one owning objective: the objective whose `requirements[]` or `signals[]` contains that definition. A definition UUID is an identifier like `metadata.uuid`: each identifier MUST be used once in the workspace (`duplicate_id`, the `id-uniqueness` check), reported on every occurrence after the first in index order, at the path the document's own revision gives it. The index MUST NOT keep last-writer-wins: a UUID resolves to its first occurrence, and a definition is in the library only when it is that first occurrence. A later definition adds nothing to its objective's effective requirements and does not make it an owner.
- A binding whose UUID is the `uuid` of a definition entry of the same objective is `self_requirement`, whoever owns that UUID. A binding whose UUID an earlier binding of the same objective already named, and resolved, is `duplicate_requirement`.
- Every UUID comparison MUST ignore case: identity and `duplicate_id`, references and bindings. Only ASCII letters fold, and a value MUST NOT be trimmed: a UUID with blanks around it (a quoted scalar) names nothing. Authors SHOULD write the canonical lowercase form.
- A binding entry gets at most one code, the first that applies in this order: `requirement_entry_mixed`, `invalid_uuid`, `invalid_ref`, `self_requirement`, `duplicate_requirement`, `requirement_tlp` ([validation.md](../validation.md#requirement-bindings-objective20)). A definition's codes (`duplicate_id` and `invalid_uuid` on its `uuid`, `invalid_ref` on its `parent`) are independent of each other. Every code is an error. Paths are written `objective.requirements[i].reuse`, positions counted from 0. `invalid_uuid` comes from the `uuid-format` check and MUST NOT be reported on the `reuse` value of an entry with an earlier code; `--check` changes which codes are reported, never which code an entry gets.
- `effective_requirements(objective)` is the ordered list of library UUIDs its entries name: each definition entry that is the library definition of its `uuid`, and each `reuse` value that resolves, in list order, each UUID once. A binding mixed with definition fields adds nothing. On `objective::1.x` it is that revision's `effective_signals`. A binding that resolves counts whatever code it gets (`self_requirement`, `duplicate_requirement`, `requirement_tlp`).
- TLP rank, least restrictive first, is `clear` < `green` < `amber` < `amber+strict` < `red`. A binding is valid when the consumer's `metadata.tlp` is the same rank as the owner's or stricter. A less restrictive consumer is `requirement_tlp`. The check reads the two objectives' `metadata.tlp`, not `sharing.toml`. When either is not a `tlp` vocabulary value, `requirement_tlp` is not reported (the vocabulary error is).
- The index record for a definition MUST keep authored `parent` (a parent requirement UUID, or absent) and MUST record the owning objective UUID separately as `owner`. Ingest MUST NOT write the objective UUID into `parent`. Relation walks use `owner` for the objective → requirement hop.
- `parent`, when set, MUST be a definition in the requirement library (`invalid_ref`) and SHOULD name a requirement in the same objective's effective set (no code is reported when it does not). It does not bind a requirement and it does not change coverage.
- Bindings are resolved against the full workspace index, also in a narrow run (`--file`, `--uuid`, `--type`). A binding's codes are reported on the consumer. A binding to a definition a winning inflight shard adds resolves; to a definition a winning shard removes is `invalid_ref`.
- A reference to an objective from a rule (`detection_model`, or an entry of [`rule.requirements`](rule-2.0.md#what-the-rule-implements)) is **direct** coverage of one objective (of any revision), or of one requirement and through it of that requirement's owning objective. Let S be `effective_requirements` of that objective (or, for a requirement reference, that requirement alone). The rule also **indirectly** covers every other objective that includes at least one requirement in S. Reason `owns` when that objective owns at least one requirement in S. Reason `shares` when it owns none and includes at least one. Each indirect objective has one reason; its via-requirements are `S ∩ effective_requirements` of that objective, in ascending UUID order. A reference resolves to its first occurrence in index order. Indirect coverage is partial: the shared requirements only, not the other objective's full composition. Reports MUST label it partial and MUST list the via-requirement UUIDs and the reason.
- The coverage walk stops at S. A requirement bound by an intermediate objective is covered only when that requirement is itself in S.
- `techniques` resolved for a rule come from the direct objective and that objective's threats. Indirect threats appear in coverage output. Their technique ids are not copied onto the rule.
- A resolved binding counts toward the minimum of one requirement. An unresolved binding does not, and is still an error. When every entry is a failing binding, only the bindings' codes are reported.
- An editor SHOULD complete `reuse` from the live workspace index, show a requirement's definition and owning objective on hover over any requirement UUID, go to the definition from a requirement UUID, and list bindings, `parent` references and rules among a definition's references.
- Codes, paths and messages MUST use the words of the document's own revision: a fault on an `objective::1.1` binding stays `signal_tlp`, whatever revision its target has.

## Definition

### Top level (DetectionObjective)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Objective display name |
| `metadata` | ObjectMetadata | yes | — | See [metadata.md](../metadata.md). `metadata.schema` is `objective::2.0`. |
| `objective` | ObjectiveBody | yes | — | Detection objective body |
| `references` | ObjectReferences | no | null | External and internal references |

### `objective.composition` (ObjectiveComposition)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `strategy` | string | yes | Detection composition strategy vocabulary |
| `description` | string | yes | How the requirements' signals compose |

### `objective` (ObjectiveBody)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `priority` | string | yes | — | Priority level |
| `type` | string | yes | — | Detection type vocabulary |
| `description` | string | yes | — | Objective narrative |
| `requirements` | list[Definition \| Binding] | yes | — | What to detect (min 1) |
| `composition` | ObjectiveComposition | yes | — | Composition strategy and description |
| `investment` | string | no | null | Investment level |
| `threats` | list[string] | no | null | Threat vector UUIDs |
| `mitre_attack` | list[string] | no | null | ATT&CK technique ids (`att&ck::1.2`) |

List order is composition order. Definitions and bindings may interleave. The composition strategy applies to the full effective list. The owning objective's composition does not change.

### `requirements[]` definition (DetectionRequirement)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Requirement name |
| `uuid` | string | yes | — | Requirement UUID. Library key. |
| `description` | string | yes | — | Requirement description |
| `data` | RequirementData | yes | — | The data it needs, and whether it is there |
| `methodology` | string | yes | — | Detection methodology vocabulary |
| `signal` | RequirementSignal | yes | — | The alert it raises once built |
| `effort` | integer | no | null | Implementation effort of the requirement, a score from `1` (lowest) to `10` (highest). Values SHOULD be within that range. Not a vocabulary term. |
| `detectors` | list[ExternalDetector] | no | null | External detector references |
| `examples` | list[DetectionExample] | no | null | Example queries |
| `parent` | string | no | null | Parent requirement UUID |

### `signal` (RequirementSignal)

What every rule that implements the requirement raises.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `severity` | string | yes | Alert severity vocabulary (`alert_severity::1.0`) |
| `entities` | list[string] | yes | What the alert names: signal entity vocabulary values, stage-scoped (`signal.entities::1.0`; e.g. `Host::Process`, `Cloud::Account`) |

### `requirements[]` binding (RequirementBinding)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `reuse` | string (UUIDv4) | yes | — | Requirement UUID of a definition in the workspace library |

A binding has no local name, description, severity, or data. Those values are read from the definition. The binding does not allocate a UUID and does not insert a second library row.

Completion of `reuse` uses the `requirement` model vocabulary ([metaschema-keywords.md](../metaschema-keywords.md)), which holds the entries of `signal`: entry id is the definition UUID, display name is `{owning objective name}::{requirement name}`, and `tide.object.parent` is the owning objective UUID. The `objective` vocabulary that rules reference lists objectives and every definition under them, of any revision.

### `data` (RequirementData)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `availability` | string | yes | Data availability level |
| `description` | string | yes | What the data must hold |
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

### Migration

A migration to this revision MUST follow [versioning](../versioning.md): an explicit command, forward only, one file at a time, `metadata.schema` set and `metadata.version` untouched. It MUST refuse a file that does not validate as declared. It is idempotent.

| `objective::1.x` | What the migration writes |
|---|---|
| `objective.signals` | `objective.requirements`, the entries in the same order |
| a definition's `severity` and `entities` | `signal.severity` and `signal.entities` |
| a definition's `data.requirements` | `data.description` |
| a binding | unchanged: `reuse` keeps its UUID |
| everything else | unchanged |

No other file changes and nothing is deployed differently: UUIDs stay, so every rule, binding and `parent` still resolves. Only one file needs a person: `objective::1.0` accepts a definition whose `uuid` is not a UUIDv4 or whose `parent` is not in the library, and this revision does not. The migration MUST refuse such a file and name the field. The migration SHOULD keep comments, key order, quoting, line endings and block scalars, and MUST read its result back before it replaces the file.

## Relationships

- [objective-1.1.md](objective-1.1.md), [objective-1.0.md](objective-1.0.md): the same objects under their earlier names. Entries of any revision reuse each other
- [metadata.md](../metadata.md): shared metadata
- [threat-1.0.md](threat-1.0.md), [threat-1.1.md](threat-1.1.md): referenced by `objective.threats`
- [rule-2.0.md](rule-2.0.md#what-the-rule-implements): `rule.requirements` lists the objectives and requirements a rule implements
- [rule-1.0.md](rule-1.0.md), [rule-1.1.md](rule-1.1.md): `detection_model` names an objective or a requirement of any revision
- [validation.md](../validation.md#requirement-bindings-objective20): binding codes
- [contracts.md](../contracts.md): how a rule states what its queries detect
- [sharing/misp-1.0.md](../sharing/misp-1.0.md): `opentide-relation` includes the owner of each reused requirement
- Vocabularies: `detection.composition`, `detection.types`, `detection.methodology`, `signal.entities`, `alert_severity`, `att&ck`, `tlp`. The `requirement` completion set is a model vocabulary, not a file under `vocabularies/`.

## Defaults & overrides

No object-level configuration overrides. See [configuration.md](../configuration.md). The vocabulary pins are in [schemas/pins/objective.toml](../../schemas/pins/objective.toml).

## Examples

A definition of its own beside one that another objective owns. The owner may be on any revision.

```yaml
name: Lateral Movement Objective
metadata:
  uuid: 00000000-0000-4000-8002-000000000021
  schema: objective::2.0
  version: 1
  created: "2026-12-23"
  modified: "2026-12-23"
  tlp: amber
objective:
  priority: High
  type: Threat
  description: Detect lateral movement that starts from stolen credentials
  composition:
    strategy: Entity
    description: Group the signals of both requirements by host
  threats:
    - 00000000-0000-4000-8001-000000000001
  requirements:
    - reuse: 00000000-0000-4000-8099-000000000011   # owned by another objective
    - name: Remote service logon
      uuid: 00000000-0000-4000-8099-000000000021
      description: A new service logon on a second host
      methodology: Behavioural
      data:
        availability: Complete
        description: Windows security events of every server
      signal:
        severity: High
        entities: [Host::Hostname]
```

A rule that lists this objective covers it directly, and covers the owner of `…8099…0011` indirectly with reason `owns`.

- Valid: [fixtures/valid/objective-2.0.yaml](../../fixtures/valid/objective-2.0.yaml), the document above
- Invalid (keys of 1.x): [fixtures/invalid/objective-2.0-legacy-keys.yaml](../../fixtures/invalid/objective-2.0-legacy-keys.yaml)
- Invalid (no entry): [fixtures/invalid/objective-2.0-no-requirements.yaml](../../fixtures/invalid/objective-2.0-no-requirements.yaml)
- Invalid (`reuse` plus `name`): [fixtures/invalid/objective-2.0-requirement-entry-mixed.yaml](../../fixtures/invalid/objective-2.0-requirement-entry-mixed.yaml)
- Migration: [fixtures/migration/objective-2.0/](../../fixtures/migration/objective-2.0/)
- Workspaces: every workspace of [fixtures/cross-object/signal-reuse/](../../fixtures/cross-object/signal-reuse/) gives the same coverage and relations with its objectives migrated, one or all of them

## History

| Version | Date | Notes |
|---------|------|-------|
| 2.0 | 2026-12-23 | Draft again, for further changes to the objective model before any release registers it ([specifications#312](https://github.com/opentidehq/specifications/issues/312)). No field changes. The rename to `requirements`, the UUIDs, `reuse` and coverage stay. |
| 2.0 | 2026-12-23 | Initial normative spec, decided with accepted [RFC 0040](../../rfcs/0040-query-contracts.md) ([specifications#307](https://github.com/opentidehq/specifications/issues/307)). Breaking: `signals` is `requirements`, a requirement's `severity` and `entities` are under `signal`, and `data.requirements` is `data.description`. No opentide release registers it yet. |
