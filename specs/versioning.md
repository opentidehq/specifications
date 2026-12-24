---
spec: versioning
version: "1.5"
schema_id: null
status: normative
supersedes: null
---

# Versioning

## Summary

`metadata.schema` says which shape an object has. `metadata.version` says how that object's content has changed. They are not interchangeable.

A workspace may contain more than one shape of the same object at once (`rule::1.0` next to `rule::1.1`, and the same for any later revision of any family). Validation, deployment, and every other feature MUST follow the shape the file declares. Supporting a revision means the whole product can read it, not only the schema check. The first family with two shapes that no single set of paths can read is `rule`: `rule::1.x` holds platform blocks in `configurations`, [`rule::2.0`](objects/rule-2.0.md) in `rule.detection`.

## Requirements

- Every Tide object MUST declare `metadata.schema` as a registered schema identifier (`{family}::{major}.{minor}`).
- Every Tide object MUST declare `metadata.version` as a business version (semver string or integer).
- Consumers MUST NOT use `metadata.version` to choose a schema.
- More than one revision of the same family MAY coexist in one workspace.
- A breaking structural change MUST introduce a new schema identifier and a new spec file. The previous revision stays valid for files that still declare it.
- A revision MUST NOT change its shape once a release registers it ([When a revision is fixed](#when-a-revision-is-fixed)). A structural change after that is a new identifier.
- Git is the history of instance content. No `revisions.json` indexer is required.
- An implementation MUST register a model for every schema identifier it claims to support. A class or pin table that is not registered is not a supported revision.
- Validation, deployment, documentation, export, query validation, promotion, sharing, and editor validation MUST use the model selected by `metadata.schema`. They MUST NOT assume a single shape per object family.
- An object's family and revision MUST be read from `metadata.schema` alone. An implementation MUST NOT infer them from the folder, the file name, or the keys that are present.
- Code that serves more than one revision of a family MUST take each field from the place the declared revision defines, through one version-neutral reader per family ([Version-neutral readers](#version-neutral-readers)). It MUST NOT try the paths of one revision and fall back to those of another.
- Diagnostics, edits, write-backs and promotion MUST use the paths of the file's own revision.
- Major and minor MUST be compared as numbers: `rule::1.10` is newer than `rule::1.9`.
- A missing or unknown `metadata.schema` MUST be an error. The implementation MUST NOT substitute the newest revision of the family.
- Loading an object MUST check it as declared. Changing `metadata.schema` MUST be an explicit migration. Validate, deploy, and the other features MUST NOT rewrite it as a side effect.
- A migration, when the implementation provides one, MUST move forward only. It MUST set `metadata.schema` to the target revision and MUST NOT change `metadata.version`.
- Each registered revision MUST have its own JSON Schema and its own template. A filename that includes a revision (`rule.1.0.schema.json`) MUST contain that revision only.
- When a family has more than one registered revision, editor validation MUST choose the schema from `metadata.schema`. Mapping a whole object folder to one schema file is not enough.
- A vocabulary file is deprecated in place, with a sunset, and MUST NOT be deleted before it or while a schema revision pins it. A new schema revision MUST NOT pin a deprecated vocabulary ([vocabularies/format.md](vocabularies/format.md#deprecated-vocabularies)).
- Authors adopt a new revision one object at a time. Shipping a revision MUST NOT require every file in the repository to change in one step.

## Definition

### Schema identifier

| Component | Format | Example |
|-----------|--------|---------|
| Family | lowercase object type | `rule`, `threat`, `objective` |
| Revision | `{major}.{minor}` | `1.0` |
| Full identifier | `{family}::{major}.{minor}` | `rule::1.0` |

### Artifact naming

| Artifact | Path pattern | Example |
|----------|--------------|---------|
| JSON Schema | `.opentide/schemas/{family}.{major}.{minor}.schema.json` | `rule.1.0.schema.json` |
| YAML template | `.opentide/templates/{family}.{major}.{minor}.template.yaml` | `rule.1.0.template.yaml` |
| IDE router | `.opentide/schemas/opentide.schema.json` | routes objects by `metadata.schema` |

Each per-revision JSON Schema MUST pin `metadata.schema` as a `const`.

### How a feature reads an object

1. **Resolve** — read `metadata.schema` and take the registered model for that identifier.
2. **Check** — validate the object against that model.
3. **Use** — read fields where that revision puts them. A `rule::1.0` deploy reads `configurations.<platform>`, and a `rule::2.0` deploy reads `rule.detection.<platform>`. Description, techniques, severity and links follow the same rule ([where a rule revision puts each field](platforms/index.md#where-a-rule-revision-puts-each-field)).

Migration is not part of that read. It is a separate action that rewrites one object onto a newer revision and then stops. The next read follows the identifier the migration wrote.

### Version-neutral readers

A feature asks for a meaning ("the block for Sentinel", "the rule's techniques"), not for a path. One reader per family answers it from the revision the document declares:

| Question | `rule::1.0`, `rule::1.1` | `rule::2.0` |
|---|---|---|
| The block for a platform | `configurations.<platform>`, else `platforms.<platform>` | `rule.detection.<platform>` |
| What the rule implements | `detection_model`, as a list of none or one | `rule.requirements` |
| The severity of a platform's alerts | `response.alert_severity` | `rule.detection.<platform>.alert_severity` |

A reader gives the value and the path it came from, so that a finding or an edit lands in the file as written. A question that a revision has no answer to (the root `status` of a `rule::2.0` document) has the answer "none", never an error and never a default taken from another revision. A plugin that is given a rule gets the same reader, or the document with its declared identifier.

### When a revision is fixed

A revision is **fixed** by the first release of opentide that registers it. From then on files exist that declare it, and its spec changes only by clarification or by a relaxation that every existing file passes.

Before that release, a normative revision that no release registers MAY be amended in place, by an accepted RFC or a correction, with a History row. Its spec says that no release registers it yet. A released implementation refuses the identifier (`unknown_schema`), so no valid file depends on the earlier text. An implementation MUST NOT register a revision in a release while an open RFC still changes a field of it in place; it waits until that RFC is accepted or withdrawn.

### Superseded and deprecated

| State of a revision | Meaning |
|---|---|
| current | The newest registered revision. `new` writes it. |
| superseded | A newer one is registered. Fully supported; a tool MAY mention the newer one as information, never as a warning. |
| deprecated | Its spec says so, with the release that will stop reading it. Still supported until then, with a warning. |

Shipping a revision supersedes the previous one. It does not deprecate it: that is a decision of its own, made after the migration has shipped.

### Coexistence

When a new revision ships, the previous one stays registered beside it. Generation emits an artifact for each. Objects opt in by setting `metadata.schema`. A file that still declares the old identifier keeps working, for deployment as well as validation, until someone migrates that file.

### Platform block revisions

A platform block has a revision of its own, `platform::<identifier>::<major>.<minor>` in the block's `schema`, apart from the rule's `metadata.schema`. A platform MAY have more than one live revision. Splunk has two: [1.0](platforms/splunk-1.0.md) and [2.0](platforms/splunk-2.0.md).

- **Selection.** The block's `schema` selects the revision. A block without one uses the platform's default revision, which [platforms](platforms/index.md) names. This differs from `metadata.schema`, whose absence is an error, because blocks without `schema` were always valid. A new revision MUST NOT become the default of a platform that has blocks without `schema`: they would change meaning.
- **Unknown identifier.** On a platform with more than one live revision, an identifier that is not one of them MUST be an error. It MUST NOT fall back to the default.
- **One contract per block.** Every feature that reads a block (validation, the editor, modifiers, deploy, plan, drift, backtest, documentation) MUST read it under the revision selected. Keys of the other revision are unknown keys.
- **Corrections.** A block is corrected in place, under the same identifier, also when the correction refuses or removes something. That is unlike an object revision, which [is fixed](#when-a-revision-is-fixed) by its first release, because the vendor decides what a block can hold. A block that is redesigned, so that both shapes have to live side by side, gets a new major revision.
- **Coexistence.** Two rules on different revisions MAY deploy to one tenant, in one run. The tenant configuration holds the keys of both, and each platform spec says which it reads.
- **One remote rule.** A block that changes revision keeps its remote rule: the newer spec MUST say how deploy finds what the older one wrote.
- **Migration** is explicit, as for objects: no command changes a block's `schema` as a side effect.
- **Artifacts.** The generated rule schema MUST choose the block's shape from its `schema`, and each revision has its own block template.

## Relationships

- [metadata.md](metadata.md) — `metadata.schema` and `metadata.version`
- [validation.md](validation.md) — the schema check is one consumer of this contract
- [deployment.md](deployment.md) — deployment is another; it uses the declared revision's fields
- [sharing.md](sharing.md) — sharing is another; it carries the document as declared
- [platforms/index.md](platforms/index.md): the platform blocks, their revisions and defaults
- [workspace.md](workspace.md) — where schemas and templates are written
- Object specs under `objects/` — one spec per revision

## Defaults & overrides

Path defaults live in bundled `paths.toml`. Clients MAY override paths via [configuration.md](configuration.md). They MUST NOT point two revisions at one schema file. Files under `.opentide/schemas/` MUST NOT be hand-edited.

## Examples

- A rule on `rule::1.0`: [fixtures/valid/rule-1.0.yaml](../fixtures/valid/rule-1.0.yaml)
- A rule on `rule::1.1`: [fixtures/valid/rule-1.1.yaml](../fixtures/valid/rule-1.1.yaml)
- A rule on `rule::2.0`: [fixtures/valid/rule-2.0.yaml](../fixtures/valid/rule-2.0.yaml)
- One rule before and after its migration: [fixtures/migration/rule-2.0/](../fixtures/migration/rule-2.0/)
- An unknown identifier: [fixtures/invalid/rule-unknown-schema.yaml](../fixtures/invalid/rule-unknown-schema.yaml)

A workspace that holds the two `rule::1.x` files validates each against its own identifier: the `rule::1.1` file may carry `metadata.reviewed`, the `rule::1.0` file may not. It deploys each from the platform block its revision defines (`configurations.<platform>` for both). Beside them a `rule::2.0` file deploys from `rule.detection.<platform>`, and one deploy sends all three.

Two revisions of one platform block: [splunk.yaml](../fixtures/platforms/splunk.yaml) (1.0) and [splunk-2.0-minimal.yaml](../fixtures/platforms/splunk-2.0-minimal.yaml) (2.0).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.5 | 2026-12-24 | [Platform block revisions](#platform-block-revisions) says what was already done: a block is corrected in place, and only a redesign gets a new major revision. |
| 1.4 | 2026-12-23 | [Platform block revisions](#platform-block-revisions): a platform may have two live revisions of its block, chosen by the block's `schema`; absent means the platform's default; an unknown identifier is an error ([RFC 0030](../rfcs/0030-splunk-2.0-saved-searches.md)). |
| 1.3 | 2026-12-23 | [Version-neutral readers](#version-neutral-readers): family and revision come from `metadata.schema` alone, and findings, edits and promotion use the paths of the file's own revision. [When a revision is fixed](#when-a-revision-is-fixed): by the first release that registers it. [Superseded and deprecated](#superseded-and-deprecated) are told apart. Every requirement of 1.1 is kept ([RFC 0012](../rfcs/0012-rule-document-shape.md), [specifications#24](https://github.com/opentidehq/specifications/issues/24)). |
| 1.2 | 2026-12-23 | File-level deprecation of a vocabulary, with a sunset ([RFC 0009](../rfcs/0009-machine-readable-vocabulary-contract.md)). |
| 1.1 | 2026-10-19 | Every feature follows `metadata.schema`, not only validation. Missing schema is an error. Migration is explicit and does not change `metadata.version` ([specifications#27](https://github.com/opentidehq/specifications/pull/27)). |
| 1.0 | 2026-06-25 | Initial spec bootstrapped from opentide `SCHEMA_REVISION.md` |
