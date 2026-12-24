# RFC 0009: A machine-readable vocabulary contract

- **RFC:** 0009
- **Title:** A machine-readable vocabulary contract
- **Author:** @behemothsecurity
- **Status:** accepted
- **Created:** 2026-10-14
- **Amended:** 2026-12-18: re-baselined against specifications `main` (c7f5c36) and opentide `development` after [RFC 0003](0003-per-key-vocabulary-versioning.md) was accepted. `malapi` is gone ([opentide#1753](https://github.com/opentidehq/opentide/issues/1753)), so there are 33 vocabulary files and four with `[[stages]]` tables; pins name `att&ck::1.2`; opentide's implementation is Rust (`crates/opentide-schema/src/vocab/`). The design changed: scoping is declared once, on the vocabulary file, instead of on each pin entry (see [Alternatives](#alternatives) for why the pin-table form was dropped), and `threat.chaining` is resolved as unscoped (reversed by the next entry). Earlier drafts are in this file's git history.
- **Amended:** 2026-12-18: the project owner settled that chaining relations are **scoped**: written `<stage>::<relation>`, canonical `sequence::precedes`. The scoped `prefix::verb` model of [format.md](../specs/vocabularies/format.md) stands, so `chaining_relations` sets `scoped = true` like `actors`, `signal.entities` and `surface`; the bare relation is an optional shorthand, not the canonical form. The key `preceeds` was a misspelling and is renamed `precedes` ([RFC 0003](0003-per-key-vocabulary-versioning.md): `chaining_relations::2.0`, pinned by the new schema revision `threat::1.1`). This reverses the 2026-12-18 amendment above on `threat.chaining`.
- **Accepted:** 2026-12-23. The normative text is [specs/vocabularies/format.md](../specs/vocabularies/format.md) 1.2, [specs/metaschema-keywords.md](../specs/metaschema-keywords.md) 1.5, [specs/vocabularies/catalog.md](../specs/vocabularies/catalog.md) 1.1 and [specs/versioning.md](../specs/versioning.md) 1.2. The open questions are settled under [Resolved questions](#resolved-questions).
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

Pin manifests (`schemas/pins/*.toml`) keep their present form. The one vocabulary change is the chaining relation rename (`preceeds` to `precedes`, [Schema ID impact](#schema-id-impact)), which needs `threat::1.1`; the scoping declaration itself adds and removes no key.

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
`crates/opentide-analysis/src/tide/vocab_model.rs`. The rule is documented nowhere, so it is a
guess that happens to hold, and where an implementation did not make it, the data disagreed with
itself. The clearest case is `chaining_relations`:

- opentide's `validate`, its documentation and its authored threats wrote bare relations
  (`relation: preceeds`), and its model set no `tide.vocab.scoped` on `threat.chaining`;
- opentide's editor, applying the shape rule, offered `sequence::preceeds` and treated a bare
  `preceeds` as unknown (`crates/opentide-analysis/src/tide/vocabs.rs` tests exactly that);
- `format.md` says a field bound to a staged vocabulary takes `<stage>::<key>`, which is the
  editor's reading, and the project owner confirmed it: **chaining relations are scoped**, written
  `<stage>::<relation>`, the canonical sequence relation being `sequence::precedes` (see
  the 2026-12-18 amendment in this RFC's header). The bare authoring was the deviation.

One implementation contradicted itself because the specification gave it nothing to read. The
same gap made `opentidehq/website` render `Account`, `Accept` and bare actor names where the
specification requires `Host::Account`, `Internet::Accept` and `att&ck::G1028`.

`chaining_relations` also shows what the shape cannot say: its relation names are unique across
its three stages (`sequence`, `atomicity`, `support`), so the prefix is not needed to tell two
keys apart, as it is for `signal.entities` and `surface` ([RFC 0005](0005-scoped-signal-entities.md)).
It is scoped anyway, because `prefix::verb` is one model for every staged vocabulary and the stage
is meaningful: `sequence::precedes` says which kind of relation a vector has to another before it
says which. Uniqueness only makes a shorthand safe (see §1): an implementation MAY accept the bare
relation, and MUST NOT suggest it.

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
`specs/metaschema-keywords.md`, `vocabularies/{actors,chaining_relations,signal.entities,surface}.vocab.toml`.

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

The four scoped vocabularies declare it, for example:

```toml
name = "Signal Entities"
field = "signal.entities"
scoped = true
```

`actors`, `signal.entities`, `surface` and `chaining_relations` set `scoped = true`: the four
vocabularies with `[[stages]]` tables. The authored value of a chaining relation is
`<stage>::<relation>`: `sequence::precedes`, `sequence::succeeds`, `atomicity::implemented`,
`atomicity::implements`, `support::enabled`, `support::enabling`, `support::synergize`. This
settles `threat.chaining` as `format.md` reads, and opentide's editor already follows it; opentide's
validation and documentation, which wrote bare relations, must follow
(see [Implementation](#implementation) and [opentide#4073](https://github.com/opentidehq/opentide/issues/4073)).

Because chaining relation names are unique across stages, and the threat specs allow it, an
implementation MAY also accept the bare relation as a shorthand and resolve it to its one stage (`precedes` is `sequence::precedes`).
The shorthand is a convenience only: the scoped form is canonical, a formatter or fix SHOULD
rewrite to it, and a completion or suggestion MUST offer it. A bare key that is not unique in a
scoped vocabulary is never accepted (`surface`, `signal.entities`).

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

Affected paths: `scripts/validate.py`, new `scripts/vocabulary_format.py`, `specs/vocabularies/catalog.md`.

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
deprecated is decided one at a time ([Resolved questions](#resolved-questions)).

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

- A vocabulary MUST NOT be deleted before its `sunset`, nor while a schema revision pins it,
  mirroring "never deleted" for object specs.
- `sunset` MUST be at least 180 days after `since`.
- A new object schema revision MUST NOT pin a deprecated vocabulary; existing revisions keep theirs.
- An empty `keys` list is allowed only on a deprecated vocabulary (the `responders` failure mode).

### Schema ID impact

Declaring scoping changes nothing: per RFC 0003 it adds and removes no key and moves no pin. The
chaining relation rename is the one contract change, and it needs a new object schema revision.

`preceeds`, the sequence relation, was a misspelling. By RFC 0003's rename rule (a rename is a
removal plus an addition, so a major contract), in `vocabularies/chaining_relations.vocab.toml`:

| Key | `version` | `removed` | In `chaining_relations::1.0` | In `chaining_relations::2.0` |
|-----|-----------|-----------|:---:|:---:|
| `preceeds` | `1.0` | `2.0` | yes | no |
| `precedes` | `2.0` | — | no | yes |

Every other relation stays at `1.0`. Description typos ("occuring") are fixed in place and change
no contract. Pins are per schema revision and a published revision's pin never moves, so
`schemas/pins/threat.toml` keeps `threat::1.0` at `chaining_relations::1.0` and gains
`threat::1.1`, identical except `threat.chaining = "chaining_relations::2.0"`
([specs/objects/threat-1.1.md](../specs/objects/threat-1.1.md), the same object as 1.0, as
`objective::1.1` is for `objective::1.0`). `threat::1.0` stays normative.

**Deprecation.** A workspace written against 1.0 must not break. Implementations SHOULD keep
accepting `preceeds` and `sequence::preceeds` in a `threat::1.0` document, where they are valid by
the pin, with a deprecation warning that names `sequence::precedes`, and SHOULD offer the
rewrite (`opentide migrate` moves a document to `threat::1.1` and rewrites each `preceeds`). On a
`threat::1.1` document `preceeds` is outside the pinned contract: a validator reports it with the
replacement named, not as an unknown relation.

### Fixture changes

Under `fixtures/`:

- `valid/vocabulary-scoped.vocab.toml`: `scoped = true`, every key staged
- `valid/vocabulary-staged-unscoped.vocab.toml`: `[[stages]]` tables, `scoped` unset, unique keys
- `invalid/vocabulary-scoped-no-stages.vocab.toml`
- `invalid/vocabulary-scoped-key-unstaged.vocab.toml`
- `invalid/vocabulary-scoped-key-undeclared-stage.vocab.toml`
- `invalid/vocabulary-unscoped-duplicate-key.vocab.toml`
- `valid/vocabulary-deprecated.vocab.toml`
- `invalid/vocabulary-deprecated-short-sunset.vocab.toml`
- `invalid/vocabulary-deprecated-unknown-replacement.vocab.toml`
- `invalid/vocabulary-deprecated-after-keys.vocab.toml`
- `invalid/vocabulary-empty-keys.vocab.toml`
- `valid/threat-1.1.yaml`: `relation: sequence::precedes` and `sequence::succeeds`, the canonical scoped form
- `valid/threat-chaining-bare.yaml`: `relation: precedes`, the bare shorthand
- `valid/threat-chaining-preceeds-1.0.yaml`: `threat::1.0`, the deprecated `preceeds`, still valid
- `invalid/threat-chaining-preceeds-1.1.yaml`: `sequence::preceeds` on `threat::1.1`, removed at `chaining_relations::2.0`
- `invalid/threat-chaining-wrong-stage.yaml`: `support::precedes`

### Vocabulary impact

`actors`, `signal.entities`, `surface` and `chaining_relations` gain `scoped = true`. The only key
change is the rename in [Schema ID impact](#schema-id-impact).

### Implementation

opentide reads vocabulary files with unknown top-level keys preserved (`Metadata.extra`), its editor
already prefers `scoped` over the shape of `stages`, and the ingest keeps both new keys when it
rewrites a file. Two things need a companion change in opentide:

- its CI compares the bundled vocabularies with this repository's `main` byte for byte, so the four
  files that gain `scoped` MUST be synced (`cargo xtask vocab sync`) when this change merges;
- the weekly ingest (`vocab-upstream.yml`) writes vocabularies here, so it MUST run
  `scripts/vocabulary_index.py` before it opens its pull request, or the index is stale in it.

opentide then:

- derives `tide.vocab.scoped` from the bound vocabulary's `scoped`, or fails a test when the
  model's attribute disagrees with it;
- reads `scoped` in the editor's vocabulary model instead of the `[[stages]]` shape (which keeps
  `threat.chaining` scoped there, as it is), and makes `validate`, `generate`, its documentation
  and `opentide migrate` write and suggest `sequence::precedes`, accepting the bare relation as
  the shorthand;
- implements `chaining_relations::2.0` and `threat::1.1`, and accepts the deprecated `preceeds`
  and `sequence::preceeds` on `threat::1.0` with a warning that names `sequence::precedes`;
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
  prefixing. That distinction already exists in the data (`att&ck`, `killchain`);
  the RFC names it instead of leaving it to inference.

## Alternatives

**Per-field `scoped` in the pin manifests (this RFC's earlier draft).** Pin values become either a
string or `{ vocab, scoped, stages }`. Rejected: `format.md` already forbids a field from being
scoped differently from its vocabulary, so the flag would be repeated on every pin entry of every
schema revision, with CI checking that the copies agree: two places to disagree for one fact. It
also needs a second pin value shape that opentide rejects today (`pins.rs` requires strings) and
every consumer must handle, and its one extra capability, per-field stage narrowing, has no user.

**Keep inferring from the `[[stages]]` shape, and write it down.** Rejected: the shape happens to
agree with the four scoped vocabularies, but it is a guess that two consumers made independently
and an implementation got wrong (`chaining_relations`); an explicit flag cannot be misread, and the
`stages = ["…"]` list shape of `att&ck` and `killchain` would stay a second meaning of one key.

**Leave `chaining_relations` unscoped, with bare relations (this RFC's 2026-12-18 first
amendment).** Rejected by the project owner: `prefix::verb` is the one model of every staged
vocabulary and `format.md` already says so; an exception would be a flag by another name and would
leave `sequence::precedes` unreachable in the editor. The uniqueness of relation names is kept as a
bare shorthand an implementation MAY accept, not as a reason to drop the prefix.

**Publish scoping from opentide.** Rejected: it inverts the authority model of
[RFC 0001](0001-authority-model.md).

**Put the resolved enums in the index.** Rejected: the most useful artifact, but megabytes for
`att&ck`, `actors` and `surface`, churning on every content change. See
[Resolved questions](#resolved-questions).

## Resolved questions

The draft left four questions open. They are settled as follows.

- **Resolved enums: not published here.** No file holds a contract's resolved key set, in the tree or
  beside it. A committed one would repeat megabytes of `att&ck`, `actors` and `surface` and change
  with every content edit. Resolution is a filter over one file ([format.md](../specs/vocabularies/format.md#contract-resolution)),
  and the index now supplies the two facts that could not be computed safely: which contract a field
  pins, and whether its values are scoped. If a consumer turns out to need the enums, they are built
  per contract from a release tag ([#46](https://github.com/opentidehq/specifications/issues/46)),
  never committed.
- **Tags and releases: [#46](https://github.com/opentidehq/specifications/issues/46).** Separable, and
  settled there. Nothing in this RFC depends on a tag.
- **Sunset enforcement: a notice, not a failure.** `sunset` is the first day a file MAY be removed, so
  a file still present after it breaks no rule. A check that fails because a date passed would turn
  red on a change that did nothing wrong, and on an old commit that was green. `validate.py` prints a
  notice instead. What is checked is what a change controls: the 180 days, the dates, the replacement,
  the catalogue mark.
- **Unpinned vocabularies: reference data, decided one at a time.** All seventeen stay. No schema
  revision names them, but that is not disuse: `metadata.pap` MUST be a `pap` name
  ([metadata.md](../specs/metadata.md)) and sharing reads it, and the weekly ingest maintains
  `att&ck.groups`, `mitigations` and `datasources`. Pinning one changes what a revision accepts, and
  deprecating one starts a clock for its readers, so each needs its own reason and its own change.
  The first candidates are `pap`, to be pinned by the next revision that carries it, and `efforts`, to
  be deprecated, since [#42](https://github.com/opentidehq/specifications/issues/42) removed its only
  pin.

Three rules were tightened on acceptance:

- The `[deprecated]` table comes before the first array of tables. opentide reads its bundled files
  item by item and refuses a table after `[[keys]]`.
- A vocabulary that any schema revision pins is not removed even after its sunset. A published
  revision stays valid and its pins never move ([RFC 0003](0003-per-key-vocabulary-versioning.md)), so
  removing the file would make that revision unresolvable; `validate.py` already fails on a pin
  without a file.
- The bare shorthand of a scoped value is allowed only where the object spec allows it, as
  `threat.chaining` does. `actors` ids are unique across stages too, and
  [threat-1.0](../specs/objects/threat-1.0.md) refuses them bare.

## References

- [#39](https://github.com/opentidehq/specifications/issues/39): the spec-change issue this RFC answers
- [#38](https://github.com/opentidehq/specifications/pull/38): retired `responders` by deletion
- [website#43](https://github.com/opentidehq/website/pull/43): the downstream `[[stages]]`-shape rule
- [RFC 0001](0001-authority-model.md): authority model
- [RFC 0003](0003-per-key-vocabulary-versioning.md): per-key vocabulary versioning and schema pins
- [RFC 0005](0005-scoped-signal-entities.md): one prefixing rule for every staged vocabulary
- `specs/vocabularies/format.md`, `specs/metaschema-keywords.md`, `specs/objects/threat-1.0.md`
