# RFC 0011: Signal reuse across detection objectives

- **RFC:** 0011
- **Title:** Signal reuse across detection objectives
- **Author:** opentide
- **Status:** accepted
- **Created:** 2026-09-29
- **Accepted:** 2026-12-13
- **Issue:** [#22](https://github.com/opentidehq/specifications/issues/22)
- **PR:** [#23](https://github.com/opentidehq/specifications/pull/23) (draft), [#180](https://github.com/opentidehq/specifications/pull/180) (acceptance)
- **Implementation:** [opentide#587](https://github.com/opentidehq/opentide/issues/587), [opentide#588](https://github.com/opentidehq/opentide/issues/588)

## Summary

A detection objective (DOM) may incorporate a signal defined on another objective that is already in the repository. That ability is a new objective schema, `objective::1.1`, specified in `specs/objects/objective-1.1.md`. The incorporating entry is a single UUID, completed from the workspace signal library. The signal keeps one UUID and one owning objective. A rule still names a single `detection_model`: an objective UUID, or the UUID of a signal defined under an objective. Coverage also counts every other DOM that includes that signal, labeled indirect and partial, so one rule covers several DOMs. The YAML key is `reuse`. Normative text is [specs/objects/objective-1.1.md](../specs/objects/objective-1.1.md). `ref` is withdrawn. See [Field name](#field-name).

Accepted on 2026-12-13, after the implementation moved to opentide's Rust core. The acceptance re-read the design against that core and took a position on every open question: see [Decisions at acceptance](#decisions-at-acceptance). The two draft codes for conditions opentide already reports under a general code are retired before any release used them: a dangling binding is `invalid_ref`, and two definitions with one UUID are `duplicate_id`. A workspace fixture set with hand-written expected results ([Test plan](#test-plan)) makes the library, the checks, coverage and the MISP relations testable.

## Motivation

Objectives inline their signals. Reusing evidence means pasting the signal into a second DOM, minting another UUID, and letting the two copies drift. `detection_model` names one objective. The coverage graph is threat → that objective → its signals → the rule. The second DOM, and the threats it lists, stay uncovered.

Detection engineers need one signal, authored once, listed by every DOM that depends on it. Completion should offer that library once the owning objective is in the repo. Coverage, documentation, explorer relation counts, and sharing relations should follow the link in every direction: the rule on the consumer, the rule on the owner, and any other DOM that lists the same signal.

Stakeholders:

- **Detection engineers** author the reference and need completion, hover text, and docs to show the real signal.
- **Coverage consumers** (generated docs, explorer, reviewers) need direct and indirect coverage distinguished, including partial coverage of another DOM's threats.
- **Implementers** need one resolution rule. The registry, the coverage walker, validation, schema generation, and MISP relations must agree on the owner.

### What the implementation does today

This is the behaviour the proposal is built against: opentide `development` at `70f2bac` (2026-12-13). Every command there runs the Rust core ([opentide#790](https://github.com/opentidehq/opentide/issues/790)); the Python modules the draft named are retired. Paths are under `crates/` in opentidehq/opentide.

- **Model.** `objective::1.0` is the only objective model (`opentide-schema/src/objects/objective.rs`: `DetectionSignal`, `ObjectiveV1_0`). `objective::1.1` has a pin table (`src/opentide/data/pins/objective.toml`) and nothing else. A document that declares it is checked against the newest model of the family, with an error at `metadata.schema` (`opentide-schema/src/revisions/dispatch.rs`). Revisions coexist through one registry (`revisions/mod.rs`, `REVISIONS`) and forward migrations proved in place (`migration.rs`). `From<RuleV1_0> for RuleV1_1` is the precedent.
- **Signal index.** On ingest each definition is indexed as `Signal { uuid, owner, node }` (`opentide-workspace/src/index.rs`). `owner` is the defining objective. The authored `parent` stays in the signal's node ([opentide#585](https://github.com/opentidehq/opentide/issues/585), released in 0.18.0). `Index::signal` ignores case; the index keys, the `id-uniqueness` rows and the reference graph compare exact text. (That was the baseline; under this RFC every comparison ignores case: see [Library and import](#library-and-import).) Families are read in the order `threat`, `objective`, `rule`, and the files of a folder in sorted order. A second definition with an indexed UUID is not indexed (first wins). The `id-uniqueness` check reports it as `duplicate_id` at `objective.signals[i].uuid`, naming the first. It reports an object's `metadata.uuid` that repeats an earlier signal's at `metadata.uuid`. A definition's `uuid` is not checked for UUIDv4. The inflight overlay re-indexes the signals of a shard that wins. It drops a preview that removes a signal another object references (`opentide-compile/src/generate/inflight.rs`).
- **Completion.** The `objective` object vocabulary lists every objective and every definition under it. A definition's entry is named `{objective name}::{signal name}`, with `tide.object.parent` set to the owner (`opentide-workspace/src/vocabularies.rs`). `detection_model` is bound to that vocabulary, so a rule may name an objective or a signal, by design ([specifications#48](https://github.com/opentidehq/specifications/pull/48)).
- **References.** A dangling `detection_model`, `objective.threats[]` or `threat.chaining[].vector` is `invalid_ref`, with a nearest-match suggestion (`opentide-workspace/src/validate/objects.rs`). The reference graph is built from the full index, so a narrow run (`--file`, `--uuid`, `--type`) resolves against every object. A definition's authored `parent` is not checked.
- **Coverage.** The documentation catalog draws the coverage graph (`opentide-compile/src/generate/docs/catalog.rs`: `coverage_graph`, `rules_for_signal`).
  - A rule whose `detection_model` is a signal is attached to that signal.
  - A rule whose `detection_model` is an objective gets an objective → rule edge, and no signal → rule edges.
  - The techniques resolver maps a signal to its owner (`opentide-compile/src/attack.rs`, `opentide-workspace/src/coverage.rs`).
- **Explorer.** `related_count` counts `owner` and `detection_model` as parents (`opentide-compile/src/generate/explorer.rs`).
- **Sharing.** An objective's `opentide-relation` values are its sorted, de-duplicated `objective.threats[]`. A rule's value is its `detection_model` (`opentide-connectors/src/share/event.rs`). Sharing 1.0 has no pull.
- **Language server.** Go-to-definition, hover and find-references resolve the UUIDs of top-level objects only. A signal UUID has no definition target (`opentide-analysis/src/tide/mod.rs`, `tide/intel.rs`).
- **TLP rank.** The sharing gate already uses one order, `clear` < `green` < `amber` < `amber+strict` < `red` (`opentide-schema/src/configuration/models.rs`, `TLP_ORDER`).

There is no content-pack import. An objective is available to the rest of the repo when its YAML is in the workspace object index: a file under `paths.objects.objective`, or an inflight shard that wins over the committed document. That index is the library. A future `share pull` would qualify only after it writes objective files into that tree. Sharing 1.0 has no pull.

## Detailed design

This is an objective schema change. Coverage, the signal library, completion, and the extra MISP relation are behavior on top of that schema. They are not a separate object family and they are not a documentation-only edit of `objective::1.0`.

### Terminology

| Term | Meaning |
|------|---------|
| DOM | A detection objective. |
| definition | A signal entry with its own `name`, `uuid`, and so on: the `objective::1.0` shape. |
| binding | A signal entry `{reuse: <uuid>}` on `objective::1.1`. |
| signal library | The definitions in the workspace index that are the first occurrence of their UUID in index order ([Library and import](#library-and-import)). |
| owner | The objective that holds the library definition of a UUID. |
| consumer | An objective that binds a signal it does not define. |
| index order | Families in the order `threat`, `objective`, `rule`. Inside a family, the workspace paths in byte order. Inside a file, `metadata.uuid`, then each definition in list order. |
| effective signals | `effective_signals(O)`: the library UUIDs that O's entries name, in list order, each once. |
| includes | O includes σ when σ is in `effective_signals(O)`. |
| D, S | For a rule, its direct DOM and the signals it implements ([Coverage](#coverage)). |
| via-signals | For an indirect DOM O: `S ∩ effective_signals(O)`, in ascending UUID order. |
| path | A field path written as keys joined by `.`, with a list position as `[i]`, counted from 0: `objective.signals[2].reuse`. `--json` gives the same path as the array of keys and positions, `field_path`. |


### Schema revision: `objective::1.1`

| | `objective::1.0` | `objective::1.1` |
|--|------------------|------------------|
| Spec file | [specs/objects/objective-1.0.md](../specs/objects/objective-1.0.md). Field tables unchanged. Pointer to 1.1 added. | [specs/objects/objective-1.1.md](../specs/objects/objective-1.1.md) |
| `metadata.schema` | `objective::1.0` | `objective::1.1` |
| Signal item | Definition only. Required `name`, `uuid`, `description`, `severity`, `methodology`, `entities`, `data`. | Definition, or a library binding |
| Status | Stays `normative`. Not deprecated. | `normative` |
| `supersedes` | `null` | `null` |

`objective::1.1` is the next minor schema revision, the same step [versioning.md](../specs/versioning.md) and [RFC 0001](0001-authority-model.md) describe for `rule::1.1`. The minor bump is the structural revision. Definitions are unchanged, so this is not `objective::2.0`.

`metadata.version` is the instance's content version. It does not select the schema, and this RFC does not change how authors bump it. Consumers route on `metadata.schema` only.

An objective that contains a binding MUST declare `metadata.schema: objective::1.1`. The same document declared as `objective::1.0` is invalid: 1.0 still requires a full definition on every signal. A definition-only objective MAY stay on `objective::1.0` forever. It MAY move to `objective::1.1` by changing `metadata.schema` and leaving the signals as definitions, because 1.1 accepts every 1.0 signal list. That migration is per object. [versioning.md](../specs/versioning.md) forbids a repository-wide cutover, so `objective::1.0` is not deprecated and authors are not required to touch DOMs that do not bind a signal.

On acceptance the new spec file is:

```yaml
---
spec: objective
version: "1.1"
schema_id: objective::1.1
status: normative
supersedes: null
---
```

The 1.1 field tables copy 1.0, then replace the signal-item rule with the definition-or-binding union. `objective-1.0.md` gains a history row and a relationship pointer: signal bindings are `objective::1.1`. Its field tables do not change.

Generated artifacts, both kept:

| Artifact | `objective::1.0` | `objective::1.1` |
|----------|------------------|------------------|
| JSON Schema | `objective.1.0.schema.json` | `objective.1.1.schema.json` |
| Template | `objective.1.0.template.yaml` | `objective.1.1.template.yaml` |

The IDE router gains a branch for `objective::1.1`. `metadata.schema` is a `const` on each artifact. [schemas/pins/objective.toml](../schemas/pins/objective.toml) gains an `["objective::1.1"]` table with the same vocabulary pins as `["objective::1.0"]`. The binding key is the `signal` model vocabulary, not a pinned `.vocab.toml` contract.

Sharing already emits `metadata.schema` verbatim. An `objective::1.1` event tells a receiver the signal list may contain bindings. A receiver that only implements 1.0 fails that object.

No new object family. No rule schema change. No vocabulary file change.

The spec, the 1.0 pointer, fixtures, pins, `SPECS.md`, and `CHANGELOG.md` are in this repository. opentide registers a second model for `objective::1.1` in its own pull request, with a forward migration of `objective::1.0` → `objective::1.1` that wraps each definition and rewrites only `metadata.schema`. That migration is the in-memory step every registered revision has. No command rewrites files: an author who wants a definition-only objective on 1.1 edits the one line.

The metadata 1.1 precedent does not apply. Metadata has no `schema_id`. An objective does, and a signal list that old `objective::1.0` parsers reject cannot keep that identifier.

### Signal item

On `objective::1.1`, each `objective.signals[]` entry is one of two shapes. Exactly one. On `objective::1.0`, only the definition exists.

**Definition** — unchanged. Required: `name`, `uuid`, `description`, `severity`, `methodology`, `entities`, `data`. Optional fields stay as they are, including `parent`.

**Binding** — one library UUID and no local definition. The YAML key is `reuse` ([Field name](#field-name)):

```yaml
- reuse: 00000000-0000-4000-8099-000000000001
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `reuse` | string (UUIDv4) | yes | Signal UUID of a definition in the workspace library |

A binding carries no local name, description, severity, methodology, entities, data, examples, detectors, effort, or `parent`. Those values are read from the definition at render, validation, and coverage time. The binding does not allocate a UUID and does not insert a second signal record.

The binding key together with any definition field is `signal_entry_mixed`.

List order is the composition order. Definitions and bindings may interleave. The objective's composition strategy applies to the full effective list. The owning objective's composition is unchanged.

`objective.signals` still requires at least one entry. A resolved binding counts. An unresolved one does not, and is still an error.

### Field name

The binding is one library UUID. The normative key, used by [specs/objects/objective-1.1.md](../specs/objects/objective-1.1.md), is `reuse`. The other rows were the alternatives. `ref` stays withdrawn.

| Key | YAML | Reads as | Cost |
|-----|------|----------|------|
| `reuse` | `- reuse: <uuid>` | Take this library signal into the composition. | Normative key in `objective::1.1`. |
| `include` | `- include: <uuid>` | This signal joins the objective. | Also how people talk about pulling in a file or a whole document. |
| `signal` | `- signal: <uuid>` | This list item is that signal. | The parent key is already `signals`, and the completion vocabulary is named `signal`. |
| `from` | `- from: <uuid>` | Origin of this slot. | Short, and easy to hear as "copied from". |
| `clone` | `- clone: <uuid>` | The word from the original request, defined as this same binding. | A clone is a fork that can drift. The spec would have to keep correcting that reading. The field is still only a UUID, with no local body. |
| `source` | `- source: <uuid>` | Where the signal is defined. | Signal `data` already uses data-source and log-source language. |
| `import` | `- import: <uuid>` | Bring in a library signal. | In this RFC, "imported" means the owning DOM is already in the repo. The key would mean a second thing. |
| bare UUID | `- <uuid>` | The array item is the completed value. A string is a binding. A mapping is a definition. | No name to dislike. A bare UUID is opaque in review, and a later overlay has to grow a oneOf around a string. |

`ref` is withdrawn. It names the pointer, and it sits beside `references` (URLs) and `opentide-relation`.

### Library and import

The **signal library** is the definitions in the workspace index that are the first occurrence of their UUID in index order. A definition is a mapping that has a `uuid` and no `reuse` key, under `objective.signals` of an objective in the index. The objective may itself fail validation. An objective whose file does not parse is not in the index, and contributes nothing: bindings to its signals are `invalid_ref`.

- **Owner.** The objective whose `signals[]` contains the library definition. Exactly one. A later definition of the same UUID is `duplicate_id`, is not in the library, and makes its objective neither owner nor includer of that UUID.
- **Imported.** The owner's document is in that index (committed object YAML, or an inflight shard that wins). A UUID typed from outside the index is not imported.
- **Identity.** The library key is the definition's `uuid`. References point at that key. They are not separate keys.

**Index order** is defined in [Terminology](#terminology). It decides which of two equal identifiers comes first. An inflight shard that wins takes the place of the document it replaces. A shard that adds an object comes after the committed objects of its family.

A signal definition's UUID is an identifier, like `metadata.uuid`. Each identifier, whether an object's `metadata.uuid` or a definition's `uuid`, MUST be used once in the workspace (`duplicate_id`, the `id-uniqueness` check). The code is reported on every occurrence after the first in index order, naming the first, at `metadata.uuid` or at `objective.signals[i].uuid`. The index MUST NOT keep last-writer-wins. A UUID resolves to its first occurrence in index order. A definition is in the library only when it is that first occurrence; the owner is its objective.

A binding target that is not a definition in the library is `invalid_ref`. That covers a UUID found nowhere, and a UUID whose first occurrence is an objective, a rule or a threat. A binding whose UUID is the `uuid` of a definition entry of the same objective is `self_signal`, whoever owns that UUID. A binding whose UUID an earlier binding of the same objective already named, and resolved, is `duplicate_signal`.

`effective_signals(objective)` is the library UUIDs its entries name, in list order, each UUID once: each definition entry that is itself the library definition of its `uuid` (a later duplicate is not), and each binding that resolves. A binding that does not resolve is left out. So is every entry of a binding on `objective::1.0`, or mixed with definition fields. A binding that resolves counts whatever code it gets (`self_signal`, `duplicate_signal`, `signal_tlp`): the object fails validation, and coverage still reads it.

Every UUID comparison ignores case: identity and `duplicate_id`, references (`detection_model`, `objective.threats[]`, `parent`), and bindings. Case is the only difference ignored: ASCII letters compare without regard to case, and a value is never trimmed, so a UUID with blanks around it (a quoted scalar) names nothing. Authors SHOULD write the canonical lowercase form. A reported or emitted UUID is lowercase, MISP relation values included ([specs/sharing/misp-1.0.md](../specs/sharing/misp-1.0.md)).

Narrow validation (`--file`, `--uuid`, `--type`) still resolves references against the full workspace index, the same way threat UUID checks do. A binding's codes are reported on the consumer, when the consumer is in scope. A change to an owner can make a consumer invalid without touching it: raising the owner's TLP, or deleting the definition. A narrow run on the owner alone does not report that. Full validation, which CI runs, reports it on the consumer.

Inflight overlay rules are unchanged. A binding to a signal whose definition arrives in a winning shard resolves. A binding to a signal that a winning shard removes is `invalid_ref`. The inflight vet treats a binding like any other reference to a signal: a preview that removes a definition bound elsewhere is dropped.

### TLP

Rank, least restrictive first, matches [`vocabularies/tlp.vocab.toml`](../vocabularies/tlp.vocab.toml): `clear` < `green` < `amber` < `amber+strict` < `red`.

A binding is valid when the consumer's `metadata.tlp` is the same rank as the owner's or stricter. A consumer that is less restrictive than the owner is `signal_tlp`. When either `metadata.tlp` is not a `tlp` vocabulary value, that is already a vocabulary error, and `signal_tlp` is not reported. The check uses the two objectives' metadata, not `sharing.toml` `max_tlp`. The order is the one the sharing gate already uses. It follows FIRST TLP 2.0, where `TLP:AMBER+STRICT` limits sharing to the recipient's organisation. `TLP:AMBER` also allows the organisation's clients ([Prior art](#prior-art)).

### Autocomplete

Add a model vocabulary named `signal`, built beside the objective model vocabulary (same builder, merged into the vocabulary index). It is not a file in `vocabularies/` and it has no schema pin.

| Entry field | Value |
|-------------|--------|
| id | definition UUID |
| `name` | `{owning objective name}::{signal name}` |
| `description` | definition description |
| `criticality` | definition severity |
| `tlp` | owning objective TLP |
| `tide.object.parent` | owning objective UUID |

Only definitions are entries. A reference does not add a row.

The `objective::1.1` metaschema binds the field. The `objective::1.0` metaschema does not grow a binding key:

```python
"reuse": {"tide.vocab": "signal"}
```

`tide.vocab` resolution is the existing model-vocabulary path used by `detection_model` / `tide.vocab: "objective"`. Generated JSON Schema turns the library into an `enum` plus descriptions, so completion and hover show the signal name, description, severity, and owning DOM.

The enum is a snapshot from the last `opentide generate schemas`. Validation uses the live index, so a newly imported DOM can be referenced before schemas are regenerated. Completion updates when schemas are regenerated, the same refresh authors already need for new objective UUIDs on `detection_model`.

### Language server

The editor is opentide's language server. It reads the live workspace index, not only the generated schemas, so it needs no regeneration.

- Completion of `reuse` SHOULD list the library from the live index, labelled `{owning objective name}::{signal name}`, with the owner and the severity as detail. It SHOULD leave out the definitions of the objective being edited.
- Hover on a signal UUID SHOULD show the definition's name, description and severity, and its owning objective. That covers a `reuse` value, a `detection_model` that names a signal, and a `parent`.
- Go-to-definition on a signal UUID SHOULD go to the definition's `uuid` line in the owner's file.
- Find-references on a definition's `uuid` SHOULD return every binding, every `parent` that names it, and every rule whose `detection_model` names it.
- The codes in [Validation codes](#validation-codes) are reported as editor diagnostics under the same codes as `opentide validate`.

Signal UUIDs stay in the `objective` model vocabulary. `detection_model` completion keeps listing objectives and every signal defined under them, because a rule may reference either. The `signal` vocabulary is a second view of the same definitions, for the binding key only. A bound signal is listed once, under its owner, in both vocabularies.

### Ownership and `parent`

Authored `parent` stays a parent **signal** UUID on a definition. It is optional. On an `objective::1.1` definition, when set, it MUST be a definition in the signal library (`invalid_ref`). It SHOULD name a signal in the same objective's effective set. No code is reported when it does not. It does not incorporate a signal and it does not change coverage. A binding has no `parent`. `objective::1.0` does not check `parent`, and this RFC adds no check there. Moving a definition-only objective to 1.1 can therefore surface a dangling `parent`.

The index record for a definition MUST keep both:

| Index field | Meaning |
|-------------|---------|
| `owner` | Owning objective UUID. Not an authored YAML field. |
| `parent` | Authored parent signal UUID, or absent. |

Ingest used to write the objective UUID into `parent` and drop the authored value. [opentide#585](https://github.com/opentidehq/opentide/issues/585) (0.18.0) stopped that, including in the inflight overlay, and indexes the objective as `owner`.

Relation walks follow `owner` for the objective → signal hop (the hop the code currently finds by reading `parent`). `parent` is only the optional signal → signal edge. `parents()` of a signal that returned the objective UUID via `parent` MUST return the objective via `owner`, and MUST NOT drop the objective hop.

### Coverage

`detection_model` remains a single UUID: an objective, or a signal defined under an objective. Rules do not gain a list of DOMs. Coverage is derived.

If `detection_model` is absent, the rule covers nothing. When it is an objective UUID, D is that objective and S is `effective_signals(D)`. When it is a signal UUID σ, D is σ's owning objective and S is {σ}: the rule implements that signal, not the rest of D.

A DOM **includes** a signal when that UUID is in its effective set.

| Relation | Rule | Kind |
|----------|------|------|
| Covers D | `detection_model` is D, or a signal D owns | **direct** |
| Covers another DOM O | O includes at least one signal that is also in S | **indirect** |

Indirect coverage has a reason. Both reasons are required:

| Reason | O |
|--------|---|
| `owns` | O is not D, and O owns at least one signal in S |
| `shares` | O is not D, O owns no signal in S, and O includes at least one signal in S |

Each indirect DOM has exactly one reason. When O owns one signal in S and only includes another, the reason is `owns`. The via-signals are every signal in `S ∩ effective_signals(O)`, reported in ascending UUID order. Indirect DOMs are reported in ascending UUID order. A `detection_model` resolves to its first occurrence in index order ([Library and import](#library-and-import)). It is a signal when that occurrence is a definition.

A rule implements every signal in S. That is true for a DOM with only local definitions and for a DOM that references foreign signals. Signal → rule edges in the coverage graph use this rule, including the no-reference case, where today they are drawn only for rules that reference a signal directly. A rule that references σ covers D directly but implements σ only; reports SHOULD show that direct cover as scoped to σ.

Indirect coverage is **partial**. It covers the shared signals, not the other DOM's full composition. Diagrams, docs, and explorer output MUST say that it is partial and MUST list the signal UUIDs in `S ∩ effective_signals(O)` plus the reason (`owns` or `shares`). They MUST NOT present the indirect DOM as a second `detection_model`.

Threats:

| Kind | Threats shown |
|------|----------------|
| direct | `D.objective.threats` |
| indirect | `O.objective.threats` for each indirect O, each annotated with the via-signals and the reason |

The walk stops at S. If A references signal S owned by B, and B references signal T owned by C, a rule whose direct DOM is A covers A (direct) and B (indirect, `owns`). It does not cover C, because T is not in A's effective set. Mutual references are valid. Walkers keep a visited set.

`techniques_resolver` and ATT&CK layer export stay on the direct DOM and that DOM's threats. Indirect threats appear in coverage output. Their technique ids are not copied onto the rule.

Documentation coverage graphs (`catalog.coverage_graph` and the pages that call it) MUST draw this set for a focused objective, rule, or threat:

- The focused objective's effective signals, resolved to definition name and owner.
- An edge from a binding objective to a foreign signal, distinct from the owner's edge (label `reuse` on the binding, owner edge unlabeled or `owns`).
- Every rule whose S contains that signal ([Coverage](#coverage)), edge signal → rule `implements`.
- Direct threats, and indirect threats marked partial with the via-signals.

Explorer relation counts MUST include each covered DOM once. A reference is a relation between the consumer objective and the owner objective.

### Sharing

On an objective, `opentide-relation` gains one value per distinct owner UUID of a bound signal, alongside the existing `objective.threats[]` values, also when the objective has no `threats`. Owners are counted once, however many of their signals are bound. Every relation value is emitted in lowercase: an owner's UUID, an `objective.threats[]` value, and a rule's `detection_model`. The objective itself is never one of its own relations: a binding whose owner is the objective itself adds no value. A binding that does not resolve has no owner and adds no value. Its object fails validation. Emission rules in [specs/sharing/misp-1.0.md](../specs/sharing/misp-1.0.md) stay: canonical lowercase UUIDs, one attribute per UUID, ascending order, still emitted when that owner was not shared to the block (informational note). Signal UUIDs are not relation values. The consumer document stores the binding key only. The definition remains on the owner document, so a receiver renders the signal from the owner event.

A binding does not change the consumer's `content_hash` when the definition text changes. The owner's hash changes, and the owner is what gets re-shared.

### Validation codes

Every code is severity `error`. "Step" is the schema check's sub-step ([specs/validation.md](../specs/validation.md#schema-check-sub-steps)). `duplicate_id` is the `id-uniqueness` check, and `invalid_uuid` the `uuid-format` check, as for every other UUID.

**Precedence.** A binding entry gets at most one code. It is the first that applies, in the order of this table, from `binding_requires_1_1` down to `signal_tlp`. An entry with neither `reuse` nor any definition field (`{}`, `{note: x}`) is `signal_entry_mixed`. Any key on a binding besides `reuse` and the definition fields is the model's unknown-key error, in the place of `signal_entry_mixed`, and no later code is reported for the entry; a binding with both a definition field and an unknown key is `signal_entry_mixed`. `invalid_uuid` comes from the `uuid-format` check, which runs before the schema check: it MUST NOT report the `reuse` value of an entry that already has an earlier code (an entry on `objective::1.0`, a mixed entry, an entry with an unknown key). Selecting checks with `--check` changes which codes are reported, never which code an entry gets. A definition's codes are independent of each other: `duplicate_id` on its `uuid`, and on `objective::1.1` `invalid_uuid` on its `uuid` and `invalid_ref` on its `parent`.

| Code | Check, step | Condition | Path | Message (illustrative) | `--json` context | Proved by |
|------|-------------|-----------|------|------------------------|------------------|-----------|
| `binding_requires_1_1` | schema, 1 | an entry has a `reuse` key on an `objective::1.0` document; the 1.0 missing-field errors for that entry are not reported | `objective.signals[i].reuse` | `reuse` is valid only on `objective::1.1` | `schema` | `fixtures/invalid/objective-1.0-signal-binding.yaml` |
| `signal_entry_mixed` | schema, 1 | on `objective::1.1`, `reuse` together with any definition field (`name`, `uuid`, `description`, `severity`, `methodology`, `entities`, `data`, `effort`, `detectors`, `examples`, `parent`), or an entry with neither | `objective.signals[i]` | an entry is a definition or a `reuse` binding, not both | `fields` (the definition fields present) | `fixtures/invalid/objective-signal-entry-mixed.yaml` |
| `invalid_uuid` | uuid-format | the `reuse` value is not a UUIDv4 (either case); on `objective::1.1`, also a definition's `uuid` | `objective.signals[i].reuse`, `objective.signals[i].uuid` | must be a UUIDv4 | `value` | `fixtures/invalid/objective-signal-bad-uuid.yaml` |
| `invalid_ref` | schema, 4 | the `reuse` value is not a definition in the library: absent, or first used by an objective, a rule or a threat. On `objective::1.1`, a definition's `parent` that is not in the library | `objective.signals[i].reuse`, `objective.signals[i].parent` | no signal definition `<uuid>` in the workspace | `value`, `family` (`signal`), `suggestion` when one is near | `signal-reuse/invalid`: `dangling.yaml` |
| `self_signal` | schema, 4 | the `reuse` value is the `uuid` of a definition entry of this objective, whoever owns it | `objective.signals[i].reuse` | `<name>` is defined in this objective; list it once | `value`, `entry` (the definition's position) | `signal-reuse/invalid`: `self.yaml`, `recased.yaml` |
| `duplicate_signal` | schema, 4 | an earlier binding of this objective already named the same UUID and resolved | `objective.signals[i].reuse` | `<name>` is already entry `<j>` of this objective (`j` counted from 0) | `value`, `entry` (the earlier binding's position) | `signal-reuse/invalid`: `dangling.yaml`, `too-open.yaml` |
| `signal_tlp` | schema, 4 | the consumer's `metadata.tlp` is less restrictive than the owner's | `objective.signals[i].reuse` | this objective is `TLP:<c>`; `<owner>` is `TLP:<o>`: a binding may not widen distribution | `value`, `owner`, `tlp`, `owner_tlp` | `signal-reuse/invalid`: `too-open.yaml`, `amber-consumer.yaml` |
| `duplicate_id` | id-uniqueness | a definition's `uuid`, or an object's `metadata.uuid`, was already used earlier in index order | `objective.signals[i].uuid`, `metadata.uuid` | `<uuid>` is already used by `<first>` | `value`, and `original`: the first occurrence's `name`, `file_name`, `file_path`, `field_path` (as today) | `signal-reuse/invalid`: `redefinition.yaml`, `recased.yaml`, `shadowed.yaml`, `rules/collision.yaml` |

`objective.signals` still requires one entry. When every entry is a binding that fails, each binding's code is reported and nothing else.

The specifications-repo fixture checker (`scripts/object_fixtures.py`) required `name`, `uuid`, `description`, `severity`, `methodology`, `entities`, and `data` on every signal. The draft ([#23](https://github.com/opentidehq/specifications/pull/23)) taught it the binding shape and the single-file codes (`binding_requires_1_1`, `signal_entry_mixed`, `invalid_uuid` on the binding value). The acceptance makes it stop at the first of them, as [Precedence](#validation-codes) requires. Cross-file resolution (`invalid_ref`, `self_signal`, `duplicate_signal`, `signal_tlp`, `duplicate_id`) is `opentide validate` against a workspace index. The checker does not grow a registry. `scripts/test_rfc_0011.py` holds a reference reading of these rules and runs it over the [workspace fixtures](#test-plan).

### Examples

The owner can stay on `objective::1.0`. The library indexes its definitions either way. The consumer that binds one of them is `objective::1.1`.

Owner, already in the repo (`objective::1.0`):

```yaml
name: Credential Access Objective
metadata:
  uuid: 00000000-0000-4000-8002-000000000001
  schema: objective::1.0
  version: 1
  created: "2026-01-01"
  modified: "2026-01-02"
  tlp: green
objective:
  priority: High
  type: Threat
  description: Detect credential access techniques
  composition:
    strategy: synergetic
    description: Compose signals for credential access detection
  threats:
    - 00000000-0000-4000-8001-000000000001
  signals:
    - name: Suspicious logon signal
      uuid: 00000000-0000-4000-8099-000000000001
      description: Suspicious authentication activity
      severity: Medium
      methodology: analytics
      entities: [Host::Hostname]
      data:
        availability: Complete
        requirements: Security event logs
```

Consumer (`objective::1.1`), after that owner is imported. Completion of `reuse` inserts the signal UUID. The description shown beside it is `Credential Access Objective::Suspicious logon signal`. The 1.0 schema artifact does not offer that key.

```yaml
name: Lateral Movement Objective
metadata:
  uuid: 00000000-0000-4000-8002-000000000002
  schema: objective::1.1
  version: 1
  created: "2026-01-01"
  modified: "2026-01-02"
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
    - reuse: 00000000-0000-4000-8099-000000000001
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

A rule with `detection_model: 00000000-0000-4000-8002-000000000002`:

| DOM | Kind | Via |
|-----|------|-----|
| Lateral Movement (`…0002`) | direct | `detection_model` |
| Credential Access (`…0001`) | indirect `owns` | `…8099…0001` |

The credential-access threat is partial, via that signal. Remote service logon is not part of that indirect cover.

A rule with `detection_model` pointing at Credential Access covers Credential Access directly and Lateral Movement indirectly with reason `shares`, via the same signal only. It does not implement Remote service logon.

A rule with `detection_model: 00000000-0000-4000-8099-000000000001` (the shared signal itself) covers Credential Access directly, scoped to that signal, and Lateral Movement indirectly with reason `shares`, via the same signal. It implements no other signal of either DOM.

### Fixtures (spec PR)

| Fixture | Expectation |
|---------|-------------|
| `fixtures/cross-object/objective-reuses-signal.yaml` | `metadata.schema: objective::1.1`. Binding value is the signal UUID in `fixtures/valid/objective-1.0.yaml` (`…8099…0001`). `metadata.tlp` is `clear` or stricter, matching that owner. Passes the shape checker. |
| `fixtures/cross-object/signal-reuse/` | Two workspaces and `expected.json` ([Test plan](#test-plan)). |
| `fixtures/invalid/objective-1.0-signal-binding.yaml` | Binding on `metadata.schema: objective::1.0`. Code `binding_requires_1_1` only. |
| `fixtures/invalid/objective-signal-entry-mixed.yaml` | Binding key plus `name`. Code `signal_entry_mixed`. |
| `fixtures/invalid/objective-signal-bad-uuid.yaml` | Binding value is not a UUIDv4. Code `invalid_uuid`. |
| `fixtures/invalid/objective-signal-unknown-key.yaml` | Binding with a key that is neither `reuse` nor a definition field. The model's unknown-key error only. |
| `fixtures/invalid/objective-root-composition.yaml` | A top-level `composition`. Unknown key ([Decision 14](#decisions-at-acceptance)). |
| `fixtures/valid/objective-1.0.yaml` | Unchanged definition, without the top-level `composition`. Still valid. |

### Test plan

`fixtures/cross-object/signal-reuse/` holds two workspaces of objectives and rules, and `expected.json`, written by hand from this RFC. `scripts/test_rfc_0011.py` runs the reference reading over both and compares. opentide vendors the directory and runs `opentide validate`, the coverage walk and the MISP relations over it.

The **valid** workspace has none of this RFC's codes. Four threats, one per objective; Exfiltration also lists Credential Access's threat, so MISP relations merge and de-duplicate. Credential Access stays on `objective::1.0` and owns the shared logon signal. Lateral Movement and Privilege Escalation bind each other's signals. Exfiltration (`amber+strict`) binds a `green` signal and names it as its own definition's `parent`. Its five rules cover every case of [Coverage](#coverage):

| Rule's `detection_model` | Direct | S | Indirect |
|---|---|---|---|
| Lateral Movement | Lateral Movement | its three signals | Credential Access `owns`, Privilege Escalation `owns` (two via-signals), Exfiltration `shares` |
| Credential Access | Credential Access | the logon signal | Lateral Movement `shares`, Exfiltration `shares` |
| the logon signal | Credential Access, scoped to it | the logon signal | Lateral Movement `shares`, Exfiltration `shares` |
| Privilege Escalation | Privilege Escalation | its two signals | Lateral Movement `owns`. Not Credential Access: the walk stops at S |
| the remote service logon signal | Lateral Movement, scoped to it | that signal | Privilege Escalation `shares` |

`expected.json` also lists each rule's direct threats and each indirect DOM's threats, each objective's effective signals, the rules that implement each signal (Exfiltration's own signal has none), and every object's `opentide-relation` values.

The **invalid** workspace reaches every cross-file code, at its expected path. `expected.json` also lists its effective signals and MISP relations:

- `dangling.yaml`:
  - a dangling binding;
  - a binding to an objective's UUID;
  - a binding to a UUID a threat used first;
  - a repeated binding in another case;
  - a dangling `parent` on 1.1.
- `self.yaml`: a self binding.
- `recased.yaml`: a redefinition in upper case (`duplicate_id`), bound by the same objective. That is `self_signal`, though Owner owns the UUID.
- `redefinition.yaml`: a redefinition on 1.0, whose dangling `parent` is not reported. It is not in the library, so Redefinition's effective signals are empty.
- `shadowed.yaml`: a definition whose UUID a threat used first.
- `rules/collision.yaml`: a rule whose `metadata.uuid` repeats a signal's (`duplicate_id` at `metadata.uuid`).
- TLP: `clear` binding `green` and then binding it again, so `duplicate_signal` wins over `signal_tlp`; and `amber` binding `amber+strict`.
- `uppercase.yaml`: a binding-only objective whose upper-case `reuse` resolves, with no diagnostic.
- `rules/upper-model.yaml`: a rule whose upper-case `detection_model` resolves; its MISP relation is lowercase.

`scripts/test_rfc_0011.py` also proves each pair of adjacent codes in [Precedence](#validation-codes) on a single entry, an unknown key on a binding, repeated bindings that do not resolve, the TLP boundaries, and the fixture checker's first-code rule and its 1.0 exemption.

opentide adds, in its own tests:

- a narrow run (`--file` on the consumer) resolves against the full index, and a narrow run on the owner does not report the consumer;
- an inflight shard that adds the owner makes a binding resolve, and one that deletes it makes it `invalid_ref`; a preview that removes a bound definition is dropped by the vet;
- a rule whose `detection_model` is a signal UUID still validates on both objective revisions;
- the forward migration changes only `metadata.schema`, and keeps the order of the entries;
- the ATT&CK layer and the techniques of a rule are unchanged by bindings;
- explorer relation counts include each covered objective once;
- the language server's completion, hover, definition and references on a signal UUID.

### Affected specs

| Path | Change on acceptance |
|------|----------------------|
| `specs/objects/objective-1.1.md` | New normative spec. `schema_id: objective::1.1`. Definition or binding. Library, owner, TLP, effective set. |
| [specs/objects/objective-1.0.md](../specs/objects/objective-1.0.md) | Unchanged field tables. History row and relationship pointer: bindings are `objective::1.1`. Status stays `normative`. |
| [specs/objects/rule-1.0.md](../specs/objects/rule-1.0.md), [rule-1.1.md](../specs/objects/rule-1.1.md) | `detection_model` names the direct DOM, or a signal and its owning DOM. The objective may be `objective::1.0` or `objective::1.1`. Indirect DOMs are derived. Field table unchanged. |
| [specs/validation.md](../specs/validation.md) | 1.29: a "Signal bindings" section with the codes above, their precedence and paths. A binding on `objective::1.0` fails schema. Checker vs `opentide validate` split. |
| [specs/metaschema-keywords.md](../specs/metaschema-keywords.md) | `signal` model vocabulary. Binding key on the 1.1 metaschema only. Objective vocabulary lists both revisions, with every signal defined under them. |
| [specs/workspace.md](../specs/workspace.md) | Artifact rows `objective.1.1.schema.json` and `objective.1.1.template.yaml`. |
| [schemas/pins/objective.toml](../schemas/pins/objective.toml) | `["objective::1.1"]` copies the `objective::1.0` pins. |
| [specs/sharing/misp-1.0.md](../specs/sharing/misp-1.0.md) | Objective relations include owners of bound signals. `schema` is still emitted verbatim, so the value may be `objective::1.1`. |
| [site/index.md](../site/index.md) | Schema table and coverage diagram include `objective::1.1`. The overview is descriptive; the object specs stay normative. |
| `fixtures/` as listed | 1.1 consumer, 1.0 rejection, checker codes in `scripts/object_fixtures.py`; the `signal-reuse/` workspaces and `scripts/test_rfc_0011.py`. |
| [SPECS.md](../SPECS.md), [CHANGELOG.md](../CHANGELOG.md), [llms.txt](../llms.txt), [rfcs/README.md](README.md) | Objective 1.1 row is `normative`; the 1.0 row stays. RFC 0011 is `accepted`. |

No change to `vocabularies/`. `objective::1.0` is not deleted and not deprecated.

### opentide follow-up

Implementation: [opentide#587](https://github.com/opentidehq/opentide/issues/587) (the schema, the library, validation, the editor) and [opentide#588](https://github.com/opentidehq/opentide/issues/588) (coverage, documentation, explorer, MISP relations). Touch points in the Rust core:

- **`opentide-schema`**
  - `objects/objective.rs`: `SignalBinding`, a definition-or-binding entry, and `ObjectiveV1_1`, which becomes the newest `Objective`.
  - The registry row and dispatch arm (`revisions/`, `objects/checks.rs`).
  - The forward step in `migration.rs`.
  - Schema, template and router for `objective::1.1` (`generate/`), with `reuse` bound to `tide.vocab: "signal"`.
  - `signal` as a model vocabulary (`vocab/mod.rs`).
- **`opentide-workspace`**
  - `index.rs`: bindings as references, and effective signals.
  - `vocabularies.rs`: the `signal` vocabulary beside `objective`.
  - `validate/`: the codes above, with explain pages under `src/opentide/data/diagnostics/`.
  - `coverage.rs`: direct and indirect cover.
- **`opentide-compile`**
  - `generate/docs/` (`catalog.rs`, `render.rs`): the coverage graph, `rules_for_signal`, and the pages.
  - `generate/explorer.rs`: relation counts.
  - `generate/inflight.rs`: the vet, for bindings.
  - `attack.rs` does not change: it stays on the direct objective.
- **`opentide-connectors`**: `share/event.rs`. `relations()` adds the owners of bound signals.
- **`opentide-analysis` and `opentide-lsp`**: completion, hover, definition and references for signal UUIDs.
- **Bindings and SDKs**: the Python and Node models (`xtask/src/pymodels.rs`), and the facade's `crates/opentide/src/models.rs`.
- **Code points the codes need.**
  - `REFERENCE_LEAVES` (`validate/objects.rs`) gains `reuse`, so a miss in the `signal` vocabulary is `invalid_ref`.
  - `Check::issue_codes` and `VALIDATION_CODES` (`validate/mod.rs`) gain the new codes.
  - `invalid_uuid` checks `reuse`, and a 1.1 definition's `uuid`.
  - `relations()` no longer returns early when an objective has no `threats`, and lowercases every value it emits.
  - `vocabularies.rs` lists a signal once, under its owner from the index, not once per objective that defines it.
- **Case and order.**
  - `id_rows` and `id_uniqueness`, `index_signals`, and the reference graph (`Graph::has`) fold case. Today only `Index::signal` does.
  - The `id-uniqueness` rows follow index order, family by family.
  - A `detection_model` resolves to its first occurrence, so the coverage resolver does not prefer the signal.
  - `Index::lookup` tries rule, threat, objective today, the reverse of index order; it follows index order.
  - The library keeps first occurrences only: a later definition of a UUID is neither in the `signal` vocabulary nor an effective signal of its objective.
- **Fixtures**: this repository's objective fixtures and `fixtures/cross-object/signal-reuse/`, vendored under `tests/fixtures/specifications/`. `xtask spec-fields` checks the 1.1 field tables.

## Drawbacks

- A widely reused signal makes every rule that implements any including DOM a partial cover of the others. That is the point of one signal, and it will inflate coverage for a signal that was referenced too freely.
- The consumer cannot override severity, examples, or data requirements. A different threshold is a new definition.
- Completion from the generated JSON Schema lags the live index until schemas are regenerated. The language server completes from the live index.
- A clear or green objective cannot bind an amber or red signal. Authors hit `signal_tlp` when they widen distribution by accident.
- An owner can break a consumer it does not know about. Raising the owner's TLP, or deleting a definition, makes every binding consumer invalid. A narrow run on the owner does not show that; full validation does.
- Remote MISP consumers see the definition only on the owner event. The consumer event carries the UUID and the relation. Its content hash does not move when the signal text changes.
- Coverage output grows by one DOM per consumer and per co-consumer.

## Alternatives

**`clone: <uuid>` on a full signal.** The starting proposal: an optional field, completed from the library, beside `name` and `uuid`. Set aside. A full entry is a second definition. Giving it the source UUID collides with the single library key. Giving it a new UUID makes a copy that drifts, and coverage can no longer treat the rule as covering the source signal. Completion of the source UUID still works under that design; the coverage requirement does not.

**Reuse authored `parent`.** Set aside. `parent` is a signal-to-signal composition edge. Ingest already stuffs the objective UUID into that field. Using it as "this entry is that signal" removes the composition edge and keeps the ambiguity.

**Several `detection_model` values on the rule.** Set aside. The rule would name DOMs by hand. The list would drift from the signals the direct DOM actually includes. Deriving indirect DOMs from the binding keeps a single authored link.

**`objective.imports: [<objective-uuid>]`.** Set aside. Importing every signal of another DOM is coarser than the signal the author meant, and coverage would claim the rest.

**A `signal::1.0` object family.** A signal file with its own `metadata.uuid` would make ownership obvious. It also moves every existing signal out of its objective. References give cross-DOM identity without that migration.

**Local overlays on a reference** (severity, examples). Set aside for this revision. Two severities for one UUID is a second signal. A later revision can add overlays if a consumer has a real case.

**Move signal UUIDs out of the objective vocabulary.** Rejected. A rule referencing a signal is part of the foundation model: `detection_model` is meant to offer every objective and every signal under it. The binding key completes against a separate `signal` vocabulary, which lists definitions only and leaves `detection_model` as it is.

**YAML key `ref`.** Withdrawn. It names a pointer, which is the mechanism, and it sits next to `references` (URLs on the objective) and `opentide-relation` without saying that the author is reusing a signal. Candidates are in [Field name](#field-name).

**Stay on `objective::1.0` and bump the spec frontmatter to 1.1.** Set aside. That pattern fits metadata, which has no schema id. A binding is not a valid 1.0 signal. Serving it under `metadata.schema: objective::1.0` makes the identifier a lie: old engines, the 1.0 JSON Schema, and a receiver that only knows 1.0 all claim to understand the document and then drop or reject the signal list. The library, coverage, and completion are the system around the change. The change itself is the schema.

**`objective::2.0`.** Set aside. A major revision is for a definition that no longer means what 1.0 said. Signal definitions are unchanged. The next structural step in [versioning.md](../specs/versioning.md) is the minor, `::1.1`.

**Deprecate `objective::1.0` in the same change.** Set aside. Deprecation tells every author to migrate. 1.0 documents stay valid, and versioning forbids a single-step repo migration. 1.0 remains normative for definition-only objectives.

## Prior art

- **Sigma `related`** (Sigma Rules Specification v2.1.0, 2025-08-02). `related` links a rule to others by `id` and a type: `derived`, `obsolete`, `merged`, `renamed`, `similar`. The link is metadata on a copy. A `derived` or `similar` rule carries its own detection, and nothing keeps it in step with its source. That is the drift this RFC removes, and the reason `clone` was set aside.
- **Sigma correlation rules** (Sigma Correlation Rules Specification v2.1.0, 2025-08-02). A correlation names its base rules under `rules`, by `id` or `name`, and does not copy them. `generate` decides whether the base rules are also emitted. `reuse` follows this model: a reference to one authored definition, resolved by the tool.
- **Elastic Security building block rules** (Elastic Security documentation, read 2026-12-13). A building block rule writes alerts that are hidden by default. Other rules query them from `.alerts-security.alerts-*`. Reuse is by reference to what the first rule produces, not by copying its query. That is run-time reuse across rules. `reuse` is design-time reuse across objectives, and it changes no deployed query.
- **FIRST TLP 2.0** (August 2022). `TLP:AMBER+STRICT` limits sharing to the recipient's organisation. `TLP:AMBER` also allows the organisation's clients. The rank in [TLP](#tlp) follows it.

## Decisions at acceptance

The draft's open questions, and the points the re-read against the Rust core raised, with the position this RFC takes:

1. **`shares` stays.** A rule covers every DOM that lists one of its signals. Dropping `shares` would hide co-consumers, though the YAML does not change.
2. **ATT&CK stays on the direct DOM.** `techniques_resolver` and the ATT&CK layer read the direct objective and its threats. Indirect threats appear in coverage output only. Copying their techniques onto the rule would count a layer twice.
3. **The TLP rank** is `clear` < `green` < `amber` < `amber+strict` < `red`, which the sharing gate already uses. An `amber+strict` objective may bind an `amber` signal. The reverse is `signal_tlp`.
4. **`parent` on 1.1** MUST be a definition in the library (`invalid_ref`), and SHOULD be in the same effective set, with no code when it is not. `objective::1.0` is not checked.
5. **Codes.**
   - `unresolved_signal` is retired for `invalid_ref`, the code every other dangling cross-object reference has.
   - `duplicate_signal_uuid` is retired for `duplicate_id`, which opentide 0.18.0 already reports from `id-uniqueness` for the same condition.
   - Neither draft code shipped in a release. Two codes for one condition would split explain pages, editor diagnostics and every consumer of `--json`.
   - The binding-specific codes stay.
   - An entry gets one code, in the order of [Validation codes](#validation-codes).
6. **Migration** is the in-memory forward step every registered revision has. It wraps each definition and rewrites only `metadata.schema`. No command rewrites files in this revision.
7. **The editor** completes, hovers, navigates and finds references on signal UUIDs from the live index ([Language server](#language-server)). That was implicit in "completion and hover" in the draft. The Rust language server did not yet resolve signal UUIDs at all.
8. **Order.** Index order decides which of two equal identifiers comes first. It is opentide's: families `threat`, `objective`, `rule`, then paths in byte order, then `metadata.uuid` before the definitions in list order. It decides the owner and where `duplicate_id` is reported, and a UUID used twice resolves to its first occurrence.
9. **`self_signal` is about the entries, not ownership.** A binding of a UUID that the same objective also defines is `self_signal`, even when another objective owns it and the definition is `duplicate_id`. `duplicate_signal` is about earlier bindings only.
10. **Case.** Every UUID comparison ignores case, not only the signal lookup. Before this RFC, a `detection_model` or a threat written in another case was `invalid_ref`. It now resolves. That widens what validates, and breaks nothing that validated. MISP relation values are lowercased, so such a document also shares. *Clarified 2026-12-19 ([opentide#4071](https://github.com/opentidehq/opentide/issues/4071)):* a comparison folds ASCII letters only and never trims. A UUID with blanks around it (a quoted scalar) names nothing, as it never did for an object reference; opentide had trimmed a signal lookup, so a padded `detection_model` naming a signal, which validated there, is now `invalid_ref`.
11. **`invalid_uuid` stays the `uuid-format` check's code**, for `reuse` as for every UUID. On `objective::1.1` a definition's `uuid` is checked too. `objective::1.0` definitions are not, like their `parent`: no 1.0 document starts failing.
12. **A definition's codes are independent.** The one-code rule is for a binding entry.
13. **The library is first occurrences.** A later definition of a UUID is `duplicate_id` only: it is not in the library, adds nothing to its objective's effective signals, and does not make its objective an owner. The draft read "every definition", which let a duplicate act as a silent binding with no TLP check.
14. **No top-level `composition`.** opentide has reported a root `composition` on an objective as an unknown key since 0.21; the composition is `objective.composition`. The `objective::1.0` spec still required both copies. This acceptance drops the root copy from `objective::1.0` and `objective::1.1` and from every fixture, as [RFC 0012](0012-rule-document-shape.md) proposed under "Other specs that name rule fields". It describes what has shipped and changes no implementation. Strictly, removing a required key from a normative revision is breaking for another tool that follows the spec; no other implementation of `objective::1.0` is known, opentide has rejected the key for six minor releases, and a document that still carries it gets the unknown-key error opentide already reports, so this is recorded as drift corrected rather than a new revision. The vocabulary pin `composition.strategy` stays in `schemas/pins/objective.toml` until opentide drops its copy.

## Unresolved questions

None. Each open question of the draft has a position in [Decisions at acceptance](#decisions-at-acceptance).

## References

- Issue [#22](https://github.com/opentidehq/specifications/issues/22)
- [specs/objects/objective-1.1.md](../specs/objects/objective-1.1.md), [specs/objects/objective-1.0.md](../specs/objects/objective-1.0.md), [specs/objects/rule-1.0.md](../specs/objects/rule-1.0.md)
- [specs/validation.md](../specs/validation.md), [specs/metaschema-keywords.md](../specs/metaschema-keywords.md)
- [specs/sharing/misp-1.0.md](../specs/sharing/misp-1.0.md) relation table
- opentide: [opentide#585](https://github.com/opentidehq/opentide/issues/585) (owner and parent), [opentide#587](https://github.com/opentidehq/opentide/issues/587), [opentide#588](https://github.com/opentidehq/opentide/issues/588); the Rust paths in [opentide follow-up](#opentide-follow-up)
- [Sigma Rules Specification v2.1.0](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md) and [Sigma Correlation Rules Specification v2.1.0](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md), 2025-08-02
- [Elastic Security: building block rules](https://www.elastic.co/guide/en/security/current/building-block-rule.html), read 2026-12-13
- [FIRST Traffic Light Protocol 2.0](https://www.first.org/tlp/)
- [RFC 0001](0001-authority-model.md) and [specs/versioning.md](../specs/versioning.md) — next structural revision is `objective::1.1`, coexist with `objective::1.0`, no repo-wide migration
