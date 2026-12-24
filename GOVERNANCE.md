---
title: Governance
description: How opentide specifications are proposed, reviewed, versioned, and published — and why the model is shaped this way.
---

# Governance

The specifications are the **normative source** for opentide. This page explains who controls them, how they change, and why the model is built this way. It is written for anyone reading the specs; the repository mechanics contributors need live in the [specifications repository](https://github.com/opentidehq/specifications).

## Why specifications exist

opentide previously mixed architecture notes, Python models, and generated JSON Schema with no single normative source, so authors, agents, and implementers had no clear precedence order. The specifications repository fixes that: it is a language-neutral, agent-friendly contract that evolves through a lightweight, transparent process.

## Authority model

```
spec markdown (here)  →  validation models (opentide)  →  JSON Schema (generated artifact)
vocabulary TOML (here) →  vocabulary bundle (opentide build)
```

Specs win on conflict. Generated JSON Schema is for editor and router validation — never for authoring normative changes. How to read the requirement keywords (MUST/SHOULD/MAY) is defined in [Conformance](conformance.md).

| Layer | Role | Source of truth? |
|-------|------|:---------------:|
| Spec markdown | Requirements and field semantics | Yes |
| Vocabulary TOML | Canonical allowed values | Yes |
| Validation models (opentide) | Runtime validation | No — implements specs |
| JSON Schema | Editor / router validation | No — generated |

## How specifications change

```mermaid
flowchart LR
  Problem["Problem"] --> Extends{"Extends or changes the framework?"}
  Extends -- yes --> Proposal["Issue, then RFC"]
  Extends -- no --> Spec["Spec update: specs/ + fixtures + changelog"]
  Proposal --> Spec
  Spec --> Impl["opentide implementation PR"]
```

1. **Decide what kind of change it is.** An RFC extends or changes the framework ([the test](#when-a-change-needs-an-rfc)). Everything else is a spec update.
2. **For an RFC, propose first.** It starts from an issue in [opentidehq/specifications](https://github.com/opentidehq/specifications/issues), is written from the template in `rfcs/`, and is reviewed as a draft. The maintainer accepts or rejects it. When the maintainer asked for the extension itself, the RFC and its specs may land together, accepted.
3. **Update the specs**, with their fixtures, the [spec index](SPECS.md) and the [changelog](CHANGELOG.md). A spec update starts here. It links the issue it settles, when there is one, and needs no issue of its own.
4. **Implement** in a separate opentide pull request, which merges after the spec.

Tracking is public GitHub only: specs here, implementation in [opentidehq/opentide](https://github.com/opentidehq/opentide).

## When a change needs an RFC

An **RFC** proposes to extend or change the opentide framework itself, as a Python Enhancement Proposal does for Python. Users, platforms and tools will have to live with it, so it is reviewed at length before it is accepted.

A **spec update** makes an existing spec more correct, more complete or sounder. It is the default, and most changes are one.

Ask these three questions. One yes means an RFC:

1. **Does it add something opentide does not have?** A platform, a query language, an object type, a workspace file, a new kind of thing that deploy manages, or a subsystem or command. One more key, check, code or vendor rule type in a spec that exists is not something new, and neither is running an existing command in another place. A family of checks is something new when it brings its own way of working and its own data, so that it could be accepted or dropped apart from the spec it plugs into.
2. **Does it open a new revision of an object schema, or a new major revision of a platform's block or a workspace file?** `rule::1.1`, `objective::2.0`, `platform::splunk::2.0`, `visibility::2.0`. An object revision that a release registers [is fixed](specs/versioning.md#when-a-revision-is-fixed), so a new shape needs a new one. A platform's block is corrected in place, also when that breaks a rule. It gets a new major revision only when it is redesigned and both shapes have to live side by side.
3. **Does it set or replace a rule that every platform, object or vocabulary follows?** Authority, versioning, deployment state, a step that every deploy takes. Repairing a shared rule so that it does what it was meant to do is a spec update.

Three times no, or not sure: it is a spec update. Say in the pull request what made you unsure.

**A quick check on the answer:** an RFC can name the new spec file, the new schema revision or the shared rule it brings. A proposal whose only home is a spec that already exists, for one platform or language, is a spec update.

None of these makes a change an RFC on its own:

- it is breaking, for the users of one platform;
- it is large, fixes many issues, or touches several specs because they repeat the same fact;
- a live tenant or the vendor's documentation contradicts the spec;
- there were alternatives to choose from;
- somebody called it an RFC.

| Change | What it is | Why |
|--------|------------|-----|
| Add Datadog as a platform ([RFC 0022](rfcs/0022-datadog-cloud-siem-platform.md)) | RFC | A new platform and a new language (question 1) |
| Levels, groups and settings for every lint ([RFC 0048](rfcs/0048-linting.md)) | RFC | A new subsystem and a new workspace file (question 1) |
| Lints for the ways around a rule ([RFC 0044](rfcs/0044-evasion-lints.md)) | RFC | A new family of checks, with a model, lists and evidence of its own (question 1) |
| Splunk's block redesigned as `platform::splunk::2.0` ([RFC 0030](rfcs/0030-splunk-2.0-saved-searches.md)) | RFC | A new major revision (question 2) |
| Every platform deploys to staging from a pull request ([RFC 0041](rfcs/0041-pull-request-staging.md)) | RFC | A new rule for all platforms (question 3) |
| One more lint, or a lint's level changed | Spec update | The design of linting stays as it is |
| HarfangLab refuses rule names over 100 characters, so validation does too | Spec update | The spec now says what the vendor does |
| A HarfangLab tenant needs one source id for Sigma and one for YARA | Spec update, breaking | One platform's setup was wrong |
| Drift compares one more field of a rule | Spec update | The rule for drift is the same, and is now met |

A spec update is still formal. Each spec it changes gets a new `version` and a History row, and the change gets its fixtures and a [changelog](CHANGELOG.md) entry. A breaking one is marked **Breaking** there, with what a user has to do. The reason for a choice goes in the spec in a sentence, and the longer discussion in the pull request. A fact nobody has confirmed is marked **Unverified** in the spec.

An extension gets one RFC. Two parts that can be accepted, built or dropped apart are two extensions. Corrections found while building it, or later, are updates to its spec and not further RFCs. When its design is settled and its text is in `specs/`, its status becomes `accepted`; it does not stay a draft after it has shipped.

## Versioning rules

- No repository-wide version (there is no "specifications v1.0"). A [tag](#tags) names a state of `main`, not a version.
- Each spec file carries its own `version` in frontmatter.
- Object schema revisions use `metadata.schema` (e.g. `rule::1.0`) and map to `specs/objects/rule-1.0.md`.
- A vocabulary file is marked `deprecated` with a sunset at least 180 days later, and is not deleted before that date or while a schema revision pins it ([Vocabulary format](specs/vocabularies/format.md#deprecated-vocabularies)).
- Object instance content uses semver in `metadata.version`; git is the authoritative history.

See [Versioning](specs/versioning.md) for the full contract, including how multiple revisions coexist.

## Tags

A tag names a **state of `main`**, so that an implementation can say which specifications it was synced from and a reviewer can compare two states (`git diff spec-2026.12.23.1 spec-2027.01.15.2 -- specs`). It is not a version: it promises no compatibility, and a higher tag is only a later state. What changed, and whether it breaks, is in each spec's `version` and the [changelog](CHANGELOG.md).

- **Name.** `spec-YYYY.MM.DD.N`: the UTC date of the tagged commit, and a number that counts that day's tags from 1. The number is always there, so two tags on one day are `spec-2026.12.23.1` and `spec-2026.12.23.2`. `N` is compared as a number.
- **When.** A push to `main` that passes the checks is tagged when content an implementation follows differs from the last tag's: `specs/`, `vocabularies/`, `schemas/`, `fixtures/` or `conformance.md`. A push that changes only proposals, governance, the changelog or tooling gets no tag. When pushes arrive faster than the job runs, one tag on the later commit covers them.
- **Who.** The `tag` job of the repository's CI, with `scripts/tag_release.py`. Nobody tags by hand; when a run failed, a maintainer runs the CI workflow on `main` again.
- **Immutable.** A tag is never moved, deleted or reused. A state that turns out wrong is corrected by a new commit, which gets the next tag.

opentide records the tag beside the commit and the content hashes in its `data/specifications.lock.json`. A lockfile synced from a commit that has no tag says so and names the commit alone.

Why this scheme: `vN` reads as a version of the whole repository, which the versioning rules exclude, and a date without a number cannot name two states of one day. Why a job and not a manual step: a forgotten tag leaves a released opentide naming no state.

## Design rationale

Why this shape, and not the obvious alternatives:

- **JSON Schema as the source of truth** — rejected: poor authoring ergonomics and hard to diff intent.
- **Python (Pydantic) models as the source of truth** — rejected: couples normative definitions to one implementation language.
- **A single monorepo** — deferred: a separate specifications repository keeps the contract language-neutral and agent-friendly.

Open questions the maintainers are still working through include automated drift detection between spec field tables and implementation models, and a bulk object-migration path. These are tracked as issues, not settled here.

## What belongs where

| In the specifications | Elsewhere |
|-----------------------|-----------|
| Normative specs (`specs/`) | CLI/SDK how-to guides ([Usage](/docs/usage/)) |
| Canonical vocabularies | Generated `.opentide/schemas/` |
| Conformance fixtures | Detection content itself |
| Governance and proposals | The published website build |
