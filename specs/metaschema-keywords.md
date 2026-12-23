---
spec: metaschema-keywords
version: "1.6"
schema_id: null
status: normative
supersedes: null
---

# Metaschema keywords

## Summary

opentide extends JSON Schema generation with `tide.*` keywords in its metaschema. At generation time the implementation walks the metaschema depth-first and resolves each keyword into standard JSON Schema constructs; the `tide.*` keywords are then stripped from the emitted client-facing schemas.

<Callout type="info">
This spec is an **implementer contract** — it defines how JSON Schema is generated from the metaschema. Detection authors do not write `tide.*` keywords; they benefit from the generated schemas transparently. Read this only if you build tooling that generates or consumes opentide schemas.
</Callout>

## Requirements

- Implementations MUST resolve all `tide.*` keywords before emitting JSON Schema artifacts.
- Vocabulary keywords MUST resolve against canonical `vocabularies/` data.
- Configuration keywords MUST resolve against merged TOML configuration at generation time.
- Emitted JSON Schema MUST NOT contain unresolved `tide.*` keys.
- Object schemas MUST pin `metadata.schema` as a `const` for IDE router discrimination.

## Definition

### `tide.meta.*`

| Keyword | Value | Effect |
|---------|-------|--------|
| `tide.meta.definition` | `true` or model name | Inline a definition model schema (e.g. `metadata`, `references`) |
| `tide.meta.deprecation` | string message | Mark field deprecated in generated schema title/description |

### `tide.vocab.*`

| Keyword | Value | Effect |
|---------|-------|--------|
| `tide.vocab` | string, bool, or list | Resolve vocabulary contract(s) to `enum` + `markdownEnumDescriptions` |
| `tide.vocab.scoped` | boolean | Authored values are `<stage>::<key>`; derived from the bound vocabulary ([below](#where-scoping-comes-from)) |
| `tide.vocab.stages` | string \| list | Filter vocabulary entries to matching stages |
| `tide.vocab.hints.no-wrap` | boolean | Disable enum value wrapping in descriptions |

#### `tide.vocab` resolution

| `tide.vocab` value | Behavior |
|--------------------|----------|
| `"severity"` (legacy unversioned) | Implementations SHOULD warn; resolve via schema pin for the field path |
| `"severity::1.0"` | Explicit vocabulary contract pin |
| `true` | Infer field name from property path → lookup schema pin |
| `["att&ck::1.0", "custom"]` | Union of contracts (existing list semantics + versions) |

When `tide.vocab` is `true`, the leaf field name is used as the vocabulary field identifier for pin lookup.

#### Where scoping comes from

A vocabulary declares its scoping once, with the top-level `scoped` of its file ([vocabularies/format.md](vocabularies/format.md#scoped-vocabularies)). `tide.vocab.scoped` is derived from it:

- An implementation MUST set `tide.vocab.scoped` to `true` on exactly the fields bound to a vocabulary that declares `scoped = true`.
- A field MUST NOT be scoped differently from its vocabulary, and an implementation MUST NOT infer scoping from the shape of the vocabulary's `stages`.
- A consumer that does not generate schemas reads the same fact for each pinned field from `bindings` in [`vocabularies/index.json`](../vocabularies/index.json).

No field uses `tide.vocab.stages`, and it has no form in the pin manifests. An RFC that needs to narrow a field to some stages defines one.

#### Schema pin resolution

Each object schema revision (`metadata.schema`, e.g. `threat::1.0`) maintains a vocabulary pin table in `schemas/pins/{threat,objective,rule}.toml`. Keys are dot-paths to vocab-constrained fields; values are versioned contract identifiers (`field::M.m`). A list adds no segment to a path. A `*` segment stands for any one key of a map (`rule.detection.*.alert_severity`), so that a new platform, or a parameter an author names, needs no change of the table. A path matches the row with the same segments first, then one with `*`.

During JSON Schema generation and validation for schema `S`:

1. If `tide.vocab` is an explicit `field::M.m` string (or list of such), use it directly.
2. If `tide.vocab` is a bare field name or `true`, look up the pin for path `P` under section `[S]` in the family pin file.
3. Resolve the contract via per-key lifecycle rules in [vocabularies/format.md](vocabularies/format.md) (cumulative minor filter + `removed`).

Implementations MUST NOT resolve pins against the latest unversioned vocabulary when a schema revision is known. If a pinned contract is unavailable, generation and strict validation MUST fail with an explicit error.

### `tide.config.*`

| Keyword | Value | Effect |
|---------|-------|--------|
| `tide.config.visibility.logsources` | truthy | Inject logsources enum from visibility config |
| `tide.config.visibility.detectors` | truthy | Inject detectors enum from visibility config |
| `tide.config.parameter-list` | string path | Fetch enum values from configuration parameter list |
| `tide.config.systems::enabled` | truthy | Inject enabled platform identifiers |
| `tide.config.system.tenants` | platform id | Inject tenant list for a platform |
| `tide.config.statuses` | truthy | Inject deployment status names and descriptions |

### `tide.template.*`

| Keyword | Value | Effect |
|---------|-------|--------|
| `tide.template.force-required` | list[string] | Fields always required in YAML templates |
| `tide.template.hide` | boolean | Omit field from generated template |
| `tide.template.spacer` | boolean | Add blank line before field in template |
| `tide.template.multiline` | boolean | Use multiline YAML style |
| `tide.template.required` | boolean | Override required state in template |
| `tide.template.no-space` | boolean | Compact spacing in template |
| `tide.template.config.default` | config path | Default value from merged configuration |
| `tide.template.config.default.enabled` | boolean | Gate default value injection |
| `tide.template.config.required` | config path | Conditionally require field from config |

### `tide.mdr.parameter`

| Keyword | Value | Effect |
|---------|-------|--------|
| `tide.mdr.parameter` | string | Maps schema field to platform deployment parameter name (Splunk, etc.) |

### `tide.placeholders`

| Keyword | Value | Effect |
|---------|-------|--------|
| `tide.placeholders` | map[string, string] | Template placeholder substitutions (e.g. `SCHEMA_VERSION`) |

### `tide.object.*`

| Keyword | Value | Effect |
|---------|-------|--------|
| `tide.object.parent` | UUID | Parent object reference for indexing |

### `recomposition`

| Keyword | Value | Effect |
|---------|-------|--------|
| `recomposition` | identifier | Expand platform rule block from registered platform schema |

### Resolution order

1. `tide.meta.definition` — expand nested models first
2. `recomposition` — platform-specific property injection
3. `tide.config.*` — configuration-driven enums
4. `tide.vocab` — vocabulary enums
5. Recurse into nested objects
6. Strip remaining `tide.*` keys for output schema

## Relationships

- [vocabularies/format.md](vocabularies/format.md) — vocabulary file format and per-key lifecycle
- [schemas/pins/](../schemas/pins/) — per-schema vocabulary pin manifests
- [RFC 0003](../rfcs/0003-per-key-vocabulary-versioning.md) — per-key versioning design
- [configuration.md](configuration.md) — config sources for `tide.config.*`
- [deployment.md](deployment.md) — statuses for `tide.config.statuses`
- [platforms/index.md](platforms/index.md) — `recomposition` and platform schemas
- [validation.md](validation.md) — metaschema-driven vocabulary and deprecation walks

## Defaults & overrides

Configuration keywords reflect merged TOML at `opentide generate schemas` time. Client overrides affect generated enums. See [configuration.md](configuration.md).

## Examples

Rule metaschema binds `detection_model` to the objective model vocabulary. That vocabulary lists every objective UUID (of any revision) and the UUID of every signal or requirement defined under an objective (named `{objective name}::{signal name}`, with `tide.object.parent` set to the objective), because a rule may implement an objective or one entry of it. The entries of `rule.requirements` on `rule::2.0` bind the same vocabulary.

```python
"detection_model": {"tide.vocab": "objective"}
```

`objective::1.1` binds `reuse` to the signal model vocabulary. Entries are signal **definitions** already in the workspace, named `{owning objective name}::{signal name}`, with `tide.object.parent` set to the owning objective UUID. `objective::1.0` has no `reuse` key. `signal` is not a file under `vocabularies/` and has no schema pin.

```python
"reuse": {"tide.vocab": "signal"}
```

On `objective::2.0`, `reuse` binds the `requirement` model vocabulary. It holds the same entries: the definitions of every revision.

Threat schema `threat::1.0` pins `threat.killchain` to `killchain::1.0` via [schemas/pins/threat.toml](../schemas/pins/threat.toml). A later `threat::2.1` revision may pin `killchain::1.1` while other pins remain at `::1.0`.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.7 | 2026-12-23 | `requirement` model vocabulary for `objective::2.0` `reuse`, with the entries of `signal` ([objective-2.0](objects/objective-2.0.md), [specifications#307](https://github.com/opentidehq/specifications/issues/307)). |
| 1.6 | 2026-12-23 | A pin path may hold a `*` segment, any one key of a map, as `rule::2.0` pins do ([RFC 0012](../rfcs/0012-rule-document-shape.md), [specifications#24](https://github.com/opentidehq/specifications/issues/24)). |
| 1.5 | 2026-12-23 | `tide.vocab.scoped` is derived from the bound vocabulary's `scoped`, never set by a field on its own or inferred from `stages` ([RFC 0009](../rfcs/0009-machine-readable-vocabulary-contract.md)). |
| 1.4 | 2026-12-11 | `schemas/pins/falco.toml` is removed with the `falco::1.0` object family, withdrawn before any release ([RFC 0029](../rfcs/0029-falco-definitions.md) rewritten). |
| 1.3 | 2026-12-11 | `schemas/pins/falco.toml`: the pin table of `falco::1.0` (draft, [RFC 0029](../rfcs/0029-falco-definitions.md)), `metadata.tlp` at `tlp::1.0`, as the other objects pin it. |
| 1.2 | 2026-10-19 | `signal` model vocabulary for `objective::1.1` `reuse` ([RFC 0011](../rfcs/0011-signal-reuse.md)). The `objective` vocabulary bound to `detection_model` keeps listing objectives and all their signals. |
| 1.1 | 2026-06-26 | Versioned `tide.vocab` and schema pin resolution ([RFC 0003](../rfcs/0003-per-key-vocabulary-versioning.md)) |
| 1.0 | 2026-06-25 | Initial spec from opentide `generation/schema_pipeline.py` and `pydantic_metaschema.py` |
