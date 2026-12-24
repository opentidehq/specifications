---
spec: vocabulary-format
version: "1.3"
schema_id: null
status: normative
supersedes: null
---

# Vocabulary format

## Summary

opentide vocabularies are TOML files (`.vocab.toml`) defining allowed enum values for object and configuration fields. Canonical copies live in `vocabularies/`; opentide bundles them at build time.

## Requirements

- Every vocabulary file MUST validate against [schemas/vocabulary.schema.json](../../schemas/vocabulary.schema.json).
- Every vocabulary file MUST declare `name` and `field` at the top level.
- Vocabulary files MUST NOT declare a top-level `version` property; versioning is per `[[keys]]` entry (see [RFC 0003](../../rfcs/0003-per-key-vocabulary-versioning.md)).
- A vocabulary MUST hold at least one `[[keys]]` entry, unless it is [deprecated](#deprecated-vocabularies).
- An entry's identity (its `name`, or its `id` when `key = "id"`) MUST be unique in the file. A key that belongs to several stages is one entry that lists them.
- An `id` MUST be unique in the file too, also where `name` is the key. A vocabulary with a `source` keeps the ids of its upstream, which MAY repeat one.
- A vocabulary whose authored values are `<stage>::<key>` MUST declare `scoped = true` ([Scoped vocabularies](#scoped-vocabularies)). A consumer MUST NOT infer scoping from the shape of `stages`.
- `vocabularies/index.json` MUST equal what `scripts/vocabulary_index.py` generates ([Vocabulary index](#vocabulary-index)).
- Clients MUST NOT override vocabulary files in `.opentide/configurations/`; extensions use `schema.toml` `[[vocabulary.*]]` entries only.
- The `field` value MUST match the YAML/JSON field path the vocabulary constrains (e.g. `tlp`, `att&ck`, `detection.methodology`).
- Sync direction MUST be **specifications → opentide** (canonical data originates here).

## Definition

### Top-level properties

| Property | Type | Required | Description |
|----------|------|----------|-------------|
| `name` | string | yes | Human-readable vocabulary name |
| `field` | string | yes | Field path this vocabulary applies to |
| `description` | string | no | Vocabulary description |
| `icon` | string | no | Display icon for UI/schema generation |
| `key` | `"name"` \| `"id"` | no | Whether entries are keyed by `name` or `id` (default: name-based) |
| `model` | boolean | no | When true, vocabulary models a nested object type |
| `keys` | array of KeyEntry | no | Enum entries |
| `stages` | array | no | The groups the keys belong to: `[[stages]]` tables (`id`, `name`, `description`) or a list of strings. Neither shape says that values are prefixed; `scoped` does |
| `scoped` | boolean | no | Authored values are `<stage>::<key>` for every field bound to this vocabulary (default: `false`) |
| `deprecated` | table | no | The vocabulary is going away ([Deprecated vocabularies](#deprecated-vocabularies)) |
| `source` | string | no | Upstream a generated vocabulary is ingested from (e.g. `mitre-attack`) |
| `source_version` | string | no | Upstream release the keys were last refreshed from (e.g. ATT&CK `20.0`) |
| `source_fetched_at` | string | no | UTC timestamp (ISO 8601) of the upstream fetch |

`source`, `source_version` and `source_fetched_at` are provenance only. They are not a contract revision and MUST NOT be read as one; contracts come from per-key `version` and `removed`.

Top-level `version` is **not** permitted. Vocabulary contract revisions (`field::major.minor`) are derived from per-key lifecycle metadata, not file stamps.

### `[[keys]]` entry

| Property | Type | Required | Description |
|----------|------|----------|-------------|
| `id` | string | no | Stable identifier (e.g. `TLP:AMBER`) |
| `name` | string | yes* | Display/slug value used in YAML |
| `version` | string | yes | Contract line when this key enters the vocabulary (`major.minor`, e.g. `1.0`) |
| `removed` | string | no | Contract line when this key leaves (`major.minor`); excludes key from contracts at or above this revision |
| `description` | string | no | Entry description (markdown in schema) |
| `icon` | string | no | Entry icon |
| `misp` | string | no | MISP taxonomy mapping |
| `tide.vocab.stages` | string \| list | no* | Stage ids this entry belongs to |

\* `name` is required when `key = "name"` (default). `tide.vocab.stages` is required when the vocabulary is `scoped`.

#### Per-key bump rules

| Change type | Key metadata | Contract effect |
|-------------|--------------|-----------------|
| Add new key | set `version` to introducing minor line | new minor contract available (e.g. `killchain::1.1`) |
| Remove key | set `removed` at next major | major contract line |
| Rename key | `removed` on old key + new key at major | major |
| Description/icon-only edit | no change | none |

#### Contract resolution

A vocabulary contract `field::M.m` resolves to all keys where:

- `version <= M.m` (cumulative minor semantics), and
- `removed` is absent or `removed > M.m`.

Object schema revisions pin explicit contracts via [schemas/pins/](../../schemas/pins/) manifests (see [RFC 0003](../../rfcs/0003-per-key-vocabulary-versioning.md)).

### Scoped vocabularies

Stages group keys. `scoped` says whether the group is part of the authored value. The two are separate: `att&ck` and `killchain` have stages (tactics, phases) and bare values (`T1059`), while `signal.entities` has stages and scoped values (`Host::Account`).

| `scoped` | Authored value | Vocabularies |
|----------|----------------|--------------|
| `true` | `<stage>::<key>`, one value for each stage of the key | `actors`, `chaining_relations`, `signal.entities`, `surface` |
| `false` or absent | the bare key; stages, if any, only classify | every other vocabulary |

**Where a consumer reads scoping.** From the vocabulary file's top-level `scoped`, or from [`vocabularies/index.json`](#vocabulary-index), which repeats it for each vocabulary and for each pinned field. Nowhere else: not from the shape of `stages`, not from the pin manifests, which name a contract and nothing about spelling.

- `scoped = true` requires `[[stages]]` tables, each with an `id`, and every key MUST name one or more of those ids in `tide.vocab.stages`.
- Every field bound to a scoped vocabulary takes `<stage>::<key>` values, and every field bound to an unscoped one takes bare keys. A field MUST NOT override its vocabulary.
- An implementation MUST set the metaschema keyword `tide.vocab.scoped` on exactly the fields bound to a scoped vocabulary ([metaschema-keywords.md](../metaschema-keywords.md#where-scoping-comes-from)).
- A bare key on a field bound to a scoped vocabulary is invalid (see [RFC 0005](../../rfcs/0005-scoped-signal-entities.md)), unless the object spec allows it as a shorthand. A spec MAY allow the shorthand only where each key of the vocabulary belongs to exactly one stage, as [`threat.chaining`](../objects/threat-1.1.md) does. The scoped form stays canonical: completion and suggestions MUST offer it, and a formatter or fix SHOULD rewrite to it.
- Stage identifiers naming a human-facing category SHOULD be capitalised (`Host`, `Protocol`). A stage naming an external framework keeps that framework's own spelling (`misp`, `att&ck`).
- Key names MAY themselves contain `::` as hierarchy within the key (`AWS::Compute::EC2`), and a key's first token MAY coincide with a stage identifier (`Security::Kerberos` is a `Protocol` key). A consumer resolving an authored value MUST therefore try the whole value as a key name **before** reading its leading token as a stage identifier.
- Declaring `scoped`, or scoping a field, changes no key's lifecycle, so it MUST NOT trigger a vocabulary contract revision under [RFC 0003](../../rfcs/0003-per-key-vocabulary-versioning.md).

### Deprecated vocabularies

A vocabulary that is going away declares a top-level `deprecated` table. The file stays in the tree, in the [catalog](catalog.md) (marked) and in the index, so a consumer that reads it has a warning and a date instead of a missing file.

| Key | Type | Required | Description |
|-----|------|:--------:|-------------|
| `since` | string | yes | ISO date the deprecation was published |
| `sunset` | string | yes | ISO date on or after which the file MAY be removed |
| `reason` | string | yes | Why it is going away |
| `replacement` | string | no | The `field` of the vocabulary that replaces it |

```toml
name = "Responders"
field = "responders"
keys = []

[deprecated]
since = "2026-10-13"
sunset = "2027-04-13"
reason = "Shipped without keys while the rule schema pinned a field to it."
```

- A vocabulary MUST NOT be deleted before it is deprecated, before its `sunset`, or while a schema revision pins it. A published revision keeps its pins ([RFC 0003](../../rfcs/0003-per-key-vocabulary-versioning.md)), so a pinned vocabulary stays for as long as that revision does.
- `sunset` MUST be at least 180 days after `since`. Both are strings, not TOML dates.
- The `[deprecated]` table MUST come before the first `[[stages]]` or `[[keys]]`, so that a reader that takes the keys one at a time sees it first.
- A new object schema revision MUST NOT pin a deprecated vocabulary. Existing revisions keep theirs.
- Only a deprecated vocabulary MAY have no keys.
- `sunset` permits removal and does not require it. A date that passes MUST NOT fail CI: `scripts/validate.py` prints a notice, and the removal is a change of its own.
- Deprecating a file changes no key's `version` or `removed` and no contract. A single key leaves through `removed`.

### Vocabulary index

[`vocabularies/index.json`](../../vocabularies/index.json) publishes every vocabulary's metadata and every pinned field's contract and scoping, so that a consumer needs neither to parse every TOML file nor to join it with the pins. It is generated by `scripts/vocabulary_index.py` and committed; CI fails when it is stale. It holds no keys, no commit and no date.

| Member | Type | Description |
|--------|------|-------------|
| `generated_by` | string | The generator |
| `count` | integer | Number of vocabularies |
| `vocabularies` | array | One entry for each file, sorted by `field` |
| `vocabularies[].field`, `file`, `name` | string | From the file |
| `vocabularies[].key` | `"name"` \| `"id"` | Which property is the key |
| `vocabularies[].scoped` | boolean | The file's `scoped` |
| `vocabularies[].stages` | list[string] | Stage ids, from either shape; empty when none |
| `vocabularies[].contracts` | list[string] | Contract lines the keys open, by `version` or `removed`, in numeric order |
| `vocabularies[].key_count` | integer | `[[keys]]` entries, over every contract: keys with a `removed` are counted |
| `vocabularies[].value_count` | integer | Authored values over every contract: one for each stage of each key when scoped, else `key_count` |
| `vocabularies[].deprecated` | object \| null | The file's `deprecated` table |
| `bindings` | object | For each object schema revision of [schemas/pins/](../../schemas/pins/), each field path's `contract` and its vocabulary's `scoped` |

```json
{
  "field": "signal.entities",
  "file": "signal.entities.vocab.toml",
  "name": "Signal Entities",
  "key": "name",
  "scoped": true,
  "stages": ["Host", "Network", "Cloud"],
  "contracts": ["1.0"],
  "key_count": 28,
  "value_count": 35,
  "deprecated": null
}
```

A vocabulary that no revision names under `bindings` is reference data: it is maintained here and versioned like any other, and no schema revision binds a field to it. That is not an error.

A consumer MUST ignore members it does not know. The index names contracts and does not resolve them: the keys of `field::M.m` come from the TOML file by [Contract resolution](#contract-resolution).

### Example file

```toml
name = "Traffic Light Protocol"
field = "tlp"
description = "TLP classification for information sharing."
key = "name"

[[keys]]
id = "TLP:CLEAR"
name = "clear"
version = "1.0"
description = "Recipients can spread this to the world."
```

## Relationships

- [catalog.md](catalog.md) — index of bundled vocabularies
- [RFC 0009](../../rfcs/0009-machine-readable-vocabulary-contract.md) — scoping, the index, and deprecation
- [metaschema-keywords.md](../metaschema-keywords.md) — `tide.vocab` keyword resolution
- [RFC 0003](../../rfcs/0003-per-key-vocabulary-versioning.md) — per-key versioning and schema pins
- [configuration.md](../configuration.md) — `schema.toml` vocabulary extensions
- [validation.md](../validation.md) — vocabulary conformance checks

## Defaults & overrides

| Mechanism | Allowed? |
|-----------|----------|
| Edit `vocabularies/*.vocab.toml` here (via RFC) | Yes |
| Client copy of `.vocab.toml` in configurations | **No** |
| `schema.toml` `[[vocabulary.*]]` extension | Yes |

### opentide sync interface

| Location | Role |
|----------|------|
| `specifications/vocabularies/` | Canonical source (this repo) |
| `opentide/src/opentide/data/vocabulary/` | Runtime bundle (copied at build) |
| `schemas/vocabulary.schema.json` | Validation schema for TOML files |
| `vocabularies/index.json` | Generated index; not part of opentide's bundle, which reads `scoped` and `deprecated` from the TOML files |

The sync script is an opentide build concern; this spec defines the data contract only.

## Examples

- Scoped: [fixtures/valid/vocabulary-scoped.vocab.toml](../../fixtures/valid/vocabulary-scoped.vocab.toml)
- Stages that only classify: [fixtures/valid/vocabulary-staged-unscoped.vocab.toml](../../fixtures/valid/vocabulary-staged-unscoped.vocab.toml)
- Deprecated: [fixtures/valid/vocabulary-deprecated.vocab.toml](../../fixtures/valid/vocabulary-deprecated.vocab.toml)
- Canonical TLP vocabulary: [vocabularies/tlp.vocab.toml](../../vocabularies/tlp.vocab.toml)
- JSON Schema: [schemas/vocabulary.schema.json](../../schemas/vocabulary.schema.json)

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.3 | 2026-12-23 | An `id` is unique in a file that has no `source`, also where `name` is the key (#309). No key and no contract changes. |
| 1.2 | 2026-12-23 | Top-level `scoped` declares that authored values are `<stage>::<key>`, and replaces reading it off the shape of `stages`; top-level `deprecated` with a sunset; the generated `vocabularies/index.json` ([RFC 0009](../../rfcs/0009-machine-readable-vocabulary-contract.md)). No key and no contract changes. |
| 1.1 | 2026-10-19 | `removed` excludes a key from contracts at or above its revision; the description said "at or below" while [Contract resolution](#contract-resolution) already required `removed > M.m`. Document the `source`, `source_version` and `source_fetched_at` provenance keys. |
| 1.1 | 2026-06-26 | Per-key `version`/`removed`; no top-level file version ([RFC 0003](../../rfcs/0003-per-key-vocabulary-versioning.md)) |
| 1.0 | 2026-06-25 | Initial spec from opentide `vocabulary.schema.json` |
