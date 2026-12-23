---
spec: threat
version: "1.1"
schema_id: threat::1.1
status: normative
supersedes: null
---

# Threat vector (TVM)

## Summary

A threat vector describes an adversary capability or scenario: severity, impact, ATT&CK mapping, and optional chaining relationships. Schema identifier: `threat::1.1`.

`threat::1.1` is the same threat vector as [`threat::1.0`](threat-1.0.md), with one vocabulary pin moved: `threat.chaining` pins `chaining_relations::2.0`, which renames the misspelled relation `preceeds` to `precedes`. [RFC 0003](../../rfcs/0003-per-key-vocabulary-versioning.md) renames a vocabulary key with a major contract and moves a pin in a new schema revision, never in a published one, so `threat::1.0` keeps `chaining_relations::1.0` and stays normative. It is not deprecated.

## Requirements

- The document MUST declare `metadata.schema: threat::1.1`.
- `name` and `criticality` MUST be present at the top level.
- `threat` body MUST be present with all required subfields.
- `threat.mitre_attack` MUST be a non-empty list of ATT&CK technique ids from vocabulary `att&ck` (YAML key `mitre_attack`; pin `att&ck::1.2`).
- `threat.impact` MUST be a non-empty `list[string]` of `impact::1.0` vocabulary names.
- `threat.leverage` MUST be a non-empty `list[string]` of `leverage::1.0` vocabulary names.
- `threat.impact` and `threat.leverage` MUST be YAML lists of tokens. A scalar string is invalid. Implementations MUST NOT accept semicolon-concatenated strings (for example `Elevation of privilege; Repudiation`) as an encoding of multiple values, neither as the field value nor as a list item.
- Implementations MUST NOT collapse a packed string to its first token (or any subset) and treat that shorter list as the field value. The packed string is invalid; the compliant encoding is a YAML list that contains every token as its own item.
- `threat.actors` when present MUST be a `list[ThreatActor]`. A list of bare strings is invalid. There is no string-list alternate form and no coercion from strings to objects.
- Each `ThreatActor.name` MUST be a scoped `actors::1.0` value (`<stage>::<id>`, for example `att&ck::G0007` or `misp::<uuid>`). Unscoped ids are invalid.
- `references` MAY be omitted.
- `threat.terrain` MUST be a non-empty explanatory string describing where and how the threat operates.
- `threat.surface` MUST be a non-empty list of `surface::1.0` vocabulary values.
- `threat.chaining` entries MUST reference valid chaining relation vocabulary values (`chaining_relations::2.0`) when present. A relation is written `<stage>::<relation>` (`sequence::succeeds`), as every scoped vocabulary is ([format.md](../vocabularies/format.md#scoped-vocabularies)); because relation names are unique across the vocabulary's stages, an implementation MAY also accept the bare relation (`succeeds`) as a shorthand. The scoped form is canonical and is the one an implementation suggests.
- The canonical spelling of the sequence relation is `sequence::precedes`. `preceeds` was a misspelling; it is removed at `chaining_relations::2.0`, so it is not valid on `threat::1.1`, scoped or bare. A validator SHOULD report it with the replacement (`sequence::precedes`) rather than as an unknown relation. A workspace written against `threat::1.0` keeps validating without change, because `threat::1.0` pins `chaining_relations::1.0` (see [threat-1.0.md](threat-1.0.md)); moving a document to 1.1 rewrites `metadata.schema` and each `preceeds` to `precedes`, and nothing else.

## Definition

### Top level (ThreatVector)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Threat vector display name |
| `criticality` | string | yes | — | Criticality vocabulary value |
| `metadata` | ObjectMetadata | yes | — | See [metadata.md](../metadata.md) |
| `threat` | ThreatBody | yes | — | Threat assessment body |
| `references` | ObjectReferences | no | null | External and internal references |

### `threat` (ThreatBody)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `description` | string | yes | — | Narrative description |
| `severity` | string | yes | — | Threat severity vocabulary (`severity::1.0`) |
| `impact` | list[string] | yes | — | Impact vocabulary names (`impact::1.0`); non-empty |
| `leverage` | list[string] | yes | — | Leverage vocabulary names (`leverage::1.0`); non-empty |
| `viability` | string | yes | — | Viability vocabulary (`viability::1.0`) |
| `terrain` | string | yes | — | Explanatory narrative about where/how the threat operates |
| `surface` | list[string] | yes | — | Threat surface vocabulary values (`surface::1.0`) |
| `mitre_attack` | list[string] | yes | — | MITRE ATT&CK technique ids (`att&ck::1.2`) |
| `actors` | list[ThreatActor] | no | null | Threat actors; each entry is a `ThreatActor` object |
| `killchain` | string \| list[string] | no | null | Kill chain stage(s) |
| `chaining` | list[ChainingEntry] | no | null | Vector chaining relationships |

`terrain` and `surface` are complementary: `terrain` is free-form prose for humans; `surface` is the controlled vocabulary used for filtering and coverage. Do not put vocabulary tokens in `terrain`.

`impact` and `leverage` are multi-valued. Catalogue content that packed several tokens into one semicolon-separated string is **non-compliant**; migrate each token to its own list item. Implementations MUST NOT collapse a packed string to its first token.

### `actors[]` (ThreatActor)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Scoped `actors::1.0` value: `att&ck::<id>` or `misp::<id>` |
| `sighting` | string | no | null | Optional sighting note or date |
| `references` | list[string] | no | null | Optional actor reference URLs |

The vocabulary pin for this field is `threat.actors.name` → `actors::1.0` (see [schemas/pins/threat.toml](../../schemas/pins/threat.toml)). Do not pin `threat.actors` as a list of bare strings.

Invalid (no coercion):

```yaml
threat:
  actors:
    - att&ck::G0007   # invalid: string, not ThreatActor
```

Valid:

```yaml
threat:
  actors:
    - name: att&ck::G0007
    - name: misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754
      sighting: "2024-11-02"
      references:
        - https://attack.mitre.org/groups/G0007
```

### `chaining` entry

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `vector` | string (UUIDv4) | yes | — | UUID of the chained threat vector |
| `relation` | string | yes | — | Chaining relation from `chaining_relations::2.0`, written `<stage>::<relation>` (bare relation accepted as a shorthand) |
| `description` | string | no | null | Why the two vectors are chained |

## Relationships

- [metadata.md](../metadata.md) — shared metadata block
- [objective-1.0.md](objective-1.0.md) and [objective-1.1.md](objective-1.1.md) — objectives MAY reference threat UUIDs in `objective.threats`
- [rule-1.0.md](rule-1.0.md) — rules link to objectives, or their signals, via `detection_model`
- [schemas/pins/threat.toml](../../schemas/pins/threat.toml) — vocabulary pins for `threat::1.1`, section `["threat::1.1"]` (`threat.actors.name`, `threat.impact`, `threat.leverage`, …)
- [threat-1.0.md](threat-1.0.md) — the same object with `chaining_relations::1.0`, where the relation is still spelled `preceeds` (deprecated). It stays normative for workspaces written against it.
- Vocabularies: `criticality`, `severity`, `impact`, `leverage`, `viability`, `surface`, `att&ck`, `actors`, `killchain`, `chaining_relations`

## Defaults & overrides

No object-level configuration overrides. Vocabulary values are canonical in `vocabularies/`. See [configuration.md](../configuration.md).

## Examples

```yaml
name: Simulated Actor
criticality: High
metadata:
  uuid: 00000000-0000-4000-8001-000000000001
  schema: threat::1.1
  version: 1
  created: "2026-01-01"
  modified: "2026-01-02"
  tlp: clear
threat:
  description: Simulated threat actor exercising credential access
  severity: Significant incident
  impact:
    - Data Breach
    - Identity Theft
  leverage:
    - Elevation of privilege
    - Repudiation
  viability: Likely
  terrain: Endpoint workstations and user devices.
  surface:
    - OS::Windows::Desktop
  mitre_attack:
    - T1059
  actors:
    - name: att&ck::G0007
    - name: misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754
      sighting: "2024-11-02"
      references:
        - https://attack.mitre.org/groups/G0007
  chaining:
    - vector: 00000000-0000-4000-8001-000000000002
      relation: sequence::precedes
      description: Credential access comes before lateral movement
```

- Valid: [fixtures/valid/threat-1.1.yaml](../../fixtures/valid/threat-1.1.yaml) (scoped `sequence::precedes`, `sequence::succeeds`)
- Valid (bare shorthand `precedes`): [fixtures/valid/threat-chaining-bare.yaml](../../fixtures/valid/threat-chaining-bare.yaml)
- Valid (`threat::1.0`, deprecated `preceeds`): [fixtures/valid/threat-chaining-preceeds-1.0.yaml](../../fixtures/valid/threat-chaining-preceeds-1.0.yaml)
- Invalid (`sequence::preceeds` on `threat::1.1`, removed at `chaining_relations::2.0`): [fixtures/invalid/threat-chaining-preceeds-1.1.yaml](../../fixtures/invalid/threat-chaining-preceeds-1.1.yaml)
- Invalid (`support::precedes`, wrong stage): [fixtures/invalid/threat-chaining-wrong-stage.yaml](../../fixtures/invalid/threat-chaining-wrong-stage.yaml)
- Valid, without chaining: [fixtures/valid/threat-1.0.yaml](../../fixtures/valid/threat-1.0.yaml) (its `metadata.schema` is `threat::1.0`)
- Invalid (missing threat body): [fixtures/invalid/threat-missing-body.yaml](../../fixtures/invalid/threat-missing-body.yaml)
- Invalid (`impact` as scalar string): [fixtures/invalid/threat-impact-as-string.yaml](../../fixtures/invalid/threat-impact-as-string.yaml)
- Invalid (semicolon-packed `leverage` string): [fixtures/invalid/threat-leverage-semicolon.yaml](../../fixtures/invalid/threat-leverage-semicolon.yaml)
- Invalid (semicolon-packed list item): [fixtures/invalid/threat-leverage-semicolon-list-item.yaml](../../fixtures/invalid/threat-leverage-semicolon-list-item.yaml)
- Invalid (empty `impact` list): [fixtures/invalid/threat-impact-empty.yaml](../../fixtures/invalid/threat-impact-empty.yaml)
- Invalid (empty `leverage` list): [fixtures/invalid/threat-leverage-empty.yaml](../../fixtures/invalid/threat-leverage-empty.yaml)
- Invalid (semicolon-packed `impact` string): [fixtures/invalid/threat-impact-semicolon.yaml](../../fixtures/invalid/threat-impact-semicolon.yaml)
- Invalid (`leverage: [High]` — not in `leverage::1.0`): [fixtures/invalid/threat-leverage-high.yaml](../../fixtures/invalid/threat-leverage-high.yaml)
- Invalid (`actors` as string list): [fixtures/invalid/threat-actors-string-list.yaml](../../fixtures/invalid/threat-actors-string-list.yaml)
- Invalid (`actors` not a list): [fixtures/invalid/threat-actors-not-list.yaml](../../fixtures/invalid/threat-actors-not-list.yaml)
- Invalid (`ThreatActor` missing `name`): [fixtures/invalid/threat-actor-missing-name.yaml](../../fixtures/invalid/threat-actor-missing-name.yaml)
- Invalid (unscoped actor id): [fixtures/invalid/threat-actor-unscoped.yaml](../../fixtures/invalid/threat-actor-unscoped.yaml)
- Invalid (wrong actor stage): [fixtures/invalid/threat-actor-wrong-stage.yaml](../../fixtures/invalid/threat-actor-wrong-stage.yaml)
- Cross-reference: [fixtures/cross-object/objective-references-threat.yaml](../../fixtures/cross-object/objective-references-threat.yaml)

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.1 | 2026-12-23 | Wording: `chaining_relations` is a *scoped* vocabulary, which its file now declares ([RFC 0009](../../rfcs/0009-machine-readable-vocabulary-contract.md)). No requirement changes. |
| 1.1 | 2026-12-18 | New schema revision: `threat.chaining` pins `chaining_relations::2.0`, which renames `preceeds` to `precedes`; every other pin equals `threat::1.0`'s. Chaining relations are written `<stage>::<relation>` (`sequence::precedes`), the bare relation accepted as a shorthand ([opentide#4073](https://github.com/opentidehq/opentide/issues/4073), [specifications#219](https://github.com/opentidehq/specifications/pull/219)). |
