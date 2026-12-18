# RFC 0009: A machine-readable vocabulary contract

- **RFC:** 0009
- **Title:** A machine-readable vocabulary contract
- **Author:** @behemothsecurity
- **Status:** draft
- **Created:** 2026-10-14
- **Amended:** 2026-12-18: re-baselined against specifications `main` (c7f5c36) and opentide `development` after [RFC 0003](0003-per-key-vocabulary-versioning.md) was accepted. `malapi` is gone ([opentide#1753](https://github.com/opentidehq/opentide/issues/1753)), so there are 33 vocabulary files and four with `[[stages]]` tables; pins name `att&ck::1.2`; opentide's implementation is Rust (`crates/opentide-schema/src/vocab/`). The design changed: scoping is declared once, on the vocabulary file, instead of on each pin entry (see [Alternatives](#alternatives) for why the pin-table form was dropped), and `threat.chaining` is resolved as unscoped. Earlier drafts are in this file's git history.
- **Issue:** [#39](https://github.com/opentidehq/specifications/issues/39)

## Summary

This repository is the normative source for opentide's taxonomy, but a machine reading it
**cannot tell whether a field's authored values are stage-prefixed** without inferring it from
the shape of a TOML key, and the inference is already wrong in one of the four staged
vocabularies. This RFC:

1. adds a top-level `scoped` boolean to the vocabulary format, so a vocabulary says once,
   explicitly, whether its authored values are `<stage>::<key>`;
2. ships a generated, CI-verified `vocabularies/index.json` that publishes each vocabulary's
   metadata and, per object schema revision, each pinned field with its contract and its scoping;
3. holds `specs/vocabularies/catalog.md` to the directory it describes;
4. gives a vocabulary a way to be deprecated in place, with a sunset date, instead of deleted.

Pin manifests (`schemas/pins/*.toml`) keep their present form. No vocabulary key is added or
removed, and no object schema revision is required.

## Motivation

### The contract is inferred, and the inference disagrees with itself

`specs/vocabularies/format.md` states:

> A field bound to a staged vocabulary MUST declare `tide.vocab.scoped`, and its authored values
> MUST be `<stage>::<key>`.

Nothing in this repository defines "staged" precisely, and nothing declares which fields set
`tide.vocab.scoped`. The format's `stages` key takes two unrelated shapes:

| Shape | Files | What it means today |
|-------|-------|---------------------|
| `[[stages]]` tables (`id`, `name`, `description`) | `actors`, `chaining_relations`, `signal.entities`, `surface` | stage namespaces, or a grouping |
| `stages = ["…"]` string list | `att&ck`, `killchain` | a classification (tactics, phases); values stay bare |

Every consumer has had to invent the same rule: *a `[[stages]]` table array means scoped
values.* [website#43](https://github.com/opentidehq/website/pull/43) does it in
`scripts/lib/vocab-derive.mjs`; opentide's editor does it in
`crates/opentide-analysis/src/tide/vocab_model.rs`. The rule is documented nowhere, and for
`chaining_relations` it is wrong:

- authored threats, opentide's documentation and its `chaining_relation_unknown` check all use
  bare relations (`relation: preceeds`);
- opentide's model sets no `tide.vocab.scoped` on `threat.chaining`;
- opentide's editor, applying the shape rule, offers `sequence::preceeds` and treats a bare
  `preceeds` as unknown (`crates/opentide-analysis/src/tide/vocabs.rs` tests exactly that);
- `format.md`, read literally, says the editor is right and every authored chaining relation is
  invalid.

One implementation contradicts itself because the specification gave it nothing to read. The
same gap made `opentidehq/website` render `Account`, `Accept` and bare actor names where the
specification requires `Host::Account`, `Internet::Accept` and `att&ck::G1028`.

`chaining_relations` shows why the shape cannot be the rule: its relation names are unique across
its three stages, and its stages (`sequence`, `atomicity`, `support`) group relations for display,
as `att&ck`'s tactics do. The reason [RFC 0005](0005-scoped-signal-entities.md) gave for
prefixing, telling identically-named keys of two stages apart, does not arise.

### Retirement has no path

Retiring `responders` ([#38](https://github.com/opentidehq/specifications/pull/38)) deleted
`responders.vocab.toml` outright; downstream, the website's deploys froze for about twenty hours.
Per-key retirement is well specified (`removed`, [RFC 0003](0003-per-key-vocabulary-versioning.md));
there is no file-level equivalent. `GOVERNANCE.md` holds object specs to a stricter rule than
vocabularies get: *"the old file is marked `deprecated`, never deleted."*

### The catalogue is not checked

`specs/vocabularies/catalog.md` is hand-maintained and is what downstream consumers read first.
`scripts/validate.py` validates each TOML, its `field`, its keys and the pins, but never compares
the catalogue with `vocabularies/`.

### Resolution is not publishable

RFC 0003 defines a contract as the resolved key set (`version <= M.m`, not `removed`). A consumer
that wants the shape of `objective::1.1`'s vocabulary fields must parse 33 TOML files, including
the 1.3 MB `att&ck.vocab.toml`, and reimplement scoping and stage expansion.

## Detailed design

### 1. Scoping is declared by the vocabulary

Affected paths: `schemas/vocabulary.schema.json`, `specs/vocabularies/format.md`,
`specs/metaschema-keywords.md`, `vocabularies/{actors,signal.entities,surface}.vocab.toml`.

A vocabulary file MAY declare a top-level `scoped` boolean, default `false`.

| Key | Type | Required | Default | Meaning |
|-----|------|:--------:|:-------:|---------|
| `scoped` | boolean | no | `false` | Authored values are `<stage>::<key>` for every field bound to this vocabulary |

Requirements:

- `scoped = true` requires `[[stages]]` tables, and every key MUST declare `tide.vocab.stages`
  naming one or more declared stage ids.
- When `scoped` is `false`, stages (either shape) are a classification only: authored values are
  the bare key, and a key's name or id MUST be unique in the file.
- Every field bound to a scoped vocabulary takes `<stage>::<key>` values; every field bound to an
  unscoped vocabulary takes bare keys. A field cannot override its vocabulary.
- `tide.vocab.scoped` remains the metaschema keyword, now derived: an implementation MUST set it
  on exactly the fields bound to a scoped vocabulary. `format.md`'s rule is restated in these
  terms, replacing "staged".
- A consumer MUST NOT infer scoping from the shape of `stages`.

The three vocabularies whose values are prefixed today declare it:

```toml
name = "Signal Entities"
field = "signal.entities"
scoped = true
```

`actors`, `signal.entities` and `surface` set `scoped = true`. `chaining_relations` keeps its
`[[stages]]` tables and leaves `scoped` unset: its relations stay bare, which is what authored
threats and opentide's validation already use. This settles `threat.chaining` against the literal
reading of `format.md` 1.1, and against opentide's editor, which must follow (see
[Implementation](#implementation) and [opentide#4073](https://github.com/opentidehq/opentide/issues/4073)).

`tide.vocab.stages` on a **field** (narrowing a field to some of a vocabulary's stages) stays in
`metaschema-keywords.md` but no field uses it; this RFC adds no machine-readable form for it. A
field that needs narrowing gets one, in the pins, in the RFC that introduces it.

### 2. A generated vocabulary index

Affected paths: new `vocabularies/index.json`, new `scripts/vocabulary_index.py`,
`specs/vocabularies/format.md`.

Committed, so a consumer can read it from a commit or a submodule without running anything, and
regenerated and compared in CI so it cannot go stale. It holds metadata, counts and bindings, not
resolved enums.

```json
{
  "generated_by": "scripts/vocabulary_index.py",
  "count": 33,
  "vocabularies": [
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
  ],
  "bindings": {
    "objective::1.1": {
      "objective.signals.entities": { "contract": "signal.entities::1.0", "scoped": true },
      "metadata.tlp": { "contract": "tlp::1.0", "scoped": false }
    }
  }
}
```

| Field | Type | Meaning |
|-------|------|---------|
| `field`, `file`, `name` | string | From the file |
| `key` | `"name"` \| `"id"` | The entry key, as the file declares it |
| `scoped` | boolean | The file's `scoped` (§1) |
| `stages` | list[string] | Stage ids, from either shape; empty when none |
| `contracts` | list[string] | Contract lines the keys introduce (`version` and `removed` values, sorted) |
| `key_count` | integer | `[[keys]]` entries |
| `value_count` | integer | Authored values: keys times their stages when scoped, else `key_count` |
| `deprecated` | object \| null | §4 |
| `bindings` | object | Per object schema revision in `schemas/pins/`, each field path's contract and its vocabulary's `scoped` |

`bindings` is the per-field flag consumers asked for in [#39](https://github.com/opentidehq/specifications/issues/39),
derived rather than authored, so it cannot disagree with the vocabulary or the pins. Today
`value_count` is 35 over 28 keys for `signal.entities` (RFC 0005's numbers), 900 over 895 for
`surface` and 1,323 for `actors`. The index carries no commit hash, so regenerating it is
deterministic and an unrelated commit does not change it.

### 3. CI holds the catalogue, the index and the pins together

Affected paths: `scripts/validate.py`, `specs/vocabularies/catalog.md`.

`validate.py` MUST additionally fail when:

- a `*.vocab.toml` file is not in the catalogue, or the catalogue lists a file that does not exist;
- a catalogue row's `Field` disagrees with the file's `field`, or the `Total:` line with the count;
- `vocabularies/index.json` differs from what `scripts/vocabulary_index.py` generates;
- a pin names a vocabulary no file provides;
- a §1 requirement fails: `scoped = true` without `[[stages]]` tables, a key of a scoped vocabulary
  without a declared stage, or a duplicate key in an unscoped one;
- a vocabulary's `keys` is empty and it is not deprecated (§4).

Seventeen vocabularies are bound by no pin today (`att&ck.groups`, `collection`, `datasources`,
`efforts`, `feasibility`, `level`, `maturity`, `mitigations`, `objectives`, `pap`, `resources`,
`rsit`, `scheduling`, `sectors`, `sophistication`, `tier`, `violation`). That is not an error:
the index shows it (a vocabulary with no `bindings` entry), and whether each should be pinned or
deprecated is tracked separately.

### 4. File-level deprecation, with a sunset

Affected paths: `schemas/vocabulary.schema.json`, `specs/vocabularies/format.md`,
`specs/versioning.md`, `GOVERNANCE.md`.

A vocabulary file MAY declare a top-level `deprecated` table. A deprecated vocabulary stays in the
tree, in the catalogue (marked) and in the index.

| Key | Type | Required | Meaning |
|-----|------|:--------:|---------|
| `since` | string | yes | ISO date the deprecation was published |
| `sunset` | string | yes | ISO date on or after which the file MAY be removed |
| `reason` | string | yes | Why it is going away |
| `replacement` | string | no | The `field` of the vocabulary that replaces it |

```toml
name = "Responders"
field = "responders"

[deprecated]
since = "2026-10-13"
sunset = "2027-04-13"
reason = "Shipped with keys = [] while the rule schema pinned a field to it. Now a deployment.toml configuration enum."
```

- A vocabulary MUST NOT be deleted before its `sunset`, mirroring "never deleted" for object specs.
- `sunset` MUST be at least 180 days after `since`.
- A new object schema revision MUST NOT pin a deprecated vocabulary; existing revisions keep theirs.
- An empty `keys` list is allowed only on a deprecated vocabulary (the `responders` failure mode).

### Schema ID impact

None. No object schema revision and no vocabulary contract changes: per RFC 0003, declaring
scoping adds and removes no key. The pins are unchanged.

### Fixture changes

Under `fixtures/`:

- `valid/vocabulary-scoped.vocab.toml`: `scoped = true`, every key staged
- `valid/vocabulary-staged-unscoped.vocab.toml`: `[[stages]]` tables, `scoped` unset, unique keys
- `invalid/vocabulary-scoped-no-stages.vocab.toml`
- `invalid/vocabulary-scoped-key-unstaged.vocab.toml`
- `invalid/vocabulary-unscoped-duplicate-key.vocab.toml`
- `valid/vocabulary-deprecated.vocab.toml`
- `invalid/vocabulary-deprecated-short-sunset.vocab.toml`
- `invalid/vocabulary-empty-keys.vocab.toml`
- `valid/threat-chaining-bare.yaml`: `relation: preceeds`

### Vocabulary impact

`actors`, `signal.entities` and `surface` gain `scoped = true`. No key changes.

### Implementation

opentide reads vocabulary files with unknown top-level keys preserved
(`VocabMetadata.extra`), and the pin files are unchanged, so the specification change cannot break
the vocabulary sync (`vocab-upstream.yml`). opentide then:

- derives `tide.vocab.scoped` from the bound vocabulary's `scoped`, or fails a test when the
  model's attribute disagrees with it;
- reads `scoped` in the editor's vocabulary model instead of the `[[stages]]` shape, which makes
  `threat.chaining` bare there too;
- exposes `scoped` in the `opentide://vocabularies` MCP resources.

`opentidehq/website` reads `scoped` (or `index.json`) instead of the shape rule.

## Drawbacks

- **A generated file in the tree.** `index.json` changes whenever a vocabulary's counts do. It is
  small (no enums, no commit hash), and the alternative is every consumer parsing 1.3 MB of TOML.
- **A 180-day sunset slows cleanup.** An unusable vocabulary sits in the tree for two quarters;
  `responders` is the argument for paying that.
- **Stricter CI.** A new vocabulary needs a catalogue row and a regenerated index; both are
  mechanical, and the second is a script.
- **"Staged" and "scoped" become two words.** A reader must learn that stages can group without
  prefixing. That distinction already exists in the data (`att&ck`, `killchain`,
  `chaining_relations`); the RFC names it instead of leaving it to inference.

## Alternatives

**Per-field `scoped` in the pin manifests (this RFC's earlier draft).** Pin values become either a
string or `{ vocab, scoped, stages }`. Rejected: `format.md` already forbids a field from being
scoped differently from its vocabulary, so the flag would be repeated on every pin entry of every
schema revision, with CI checking that the copies agree: two places to disagree for one fact. It
also needs a second pin value shape that opentide rejects today (`pins.rs` requires strings) and
every consumer must handle, and its one extra capability, per-field stage narrowing, has no user.

**Keep inferring from the `[[stages]]` shape, and write it down.** Rejected: it would make every
authored `threat.chaining` relation invalid, for no gain, since chaining keys never collide. Or it
would need an exception for `chaining_relations`, which is a flag by another name.

**Make `chaining_relations` scoped, as `format.md` 1.1 reads.** Rejected: it rewrites every
authored chaining relation (`sequence::preceeds`) to disambiguate keys that are already unique,
and contradicts opentide's validation and documentation. RFC 0005's single rule still holds:
every scoped vocabulary prefixes, without exception; the RFC only stops "has `[[stages]]` tables"
from implying "scoped".

**Publish scoping from opentide.** Rejected: it inverts the authority model of
[RFC 0001](0001-authority-model.md).

**Put the resolved enums in the index.** Deferred: the most useful artifact, but megabytes for
`att&ck`, `actors` and `surface`, churning on every content change. See below.

## Unresolved questions

- **Resolved enums.** A file per contract revision, built at release rather than committed, is the
  likely shape. It needs release tags first.
- **Tags and releases.** This repository has no tags and no releases; the website pins a submodule
  commit. Separable from this RFC and the cheapest fix on the list.
- **Sunset enforcement.** Should CI fail once a deprecated vocabulary is past its `sunset`?
- **Unpinned vocabularies.** Should each of the seventeen be pinned to a field, deprecated, or left
  as reference data?

## References

- [#39](https://github.com/opentidehq/specifications/issues/39): the spec-change issue this RFC answers
- [#38](https://github.com/opentidehq/specifications/pull/38): retired `responders` by deletion
- [website#43](https://github.com/opentidehq/website/pull/43): the downstream `[[stages]]`-shape rule
- [RFC 0001](0001-authority-model.md): authority model
- [RFC 0003](0003-per-key-vocabulary-versioning.md): per-key vocabulary versioning and schema pins
- [RFC 0005](0005-scoped-signal-entities.md): one prefixing rule for every staged vocabulary
- `specs/vocabularies/format.md`, `specs/metaschema-keywords.md`, `specs/objects/threat-1.0.md`
