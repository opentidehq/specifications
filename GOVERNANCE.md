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
  Issue["Issue: problem + affected specs"] --> Proposal["Proposal / RFC (for breaking or non-trivial change)"]
  Proposal --> Spec["specs/ + fixtures updated"]
  Spec --> Impl["opentide implementation PR"]
```

1. **Raise a GitHub issue** in [opentidehq/specifications](https://github.com/opentidehq/specifications) describing the problem, the affected specs, and acceptance criteria. opentide tracking is **public GitHub only** — never Linear or other private trackers. Implementation follow-up belongs in [opentidehq/opentide](https://github.com/opentidehq/opentide).
2. **Write a proposal** for non-trivial or breaking changes (an RFC). Maintainers accept or reject it; breaking changes must reference an accepted proposal.
3. **Update the specs** — the affected spec files, conformance fixtures, and the [spec index](SPECS.md). Bump each spec's `version` in frontmatter; a breaking object change gets a new spec file (e.g. `rule-1.1.md`) and the old file is marked `deprecated`, never deleted.
4. **Implement** in a separate opentide PR that aligns the validation models, generation, and tests.

Contributors: issue and PR templates, the RFC template, and CI live in the [specifications repository](https://github.com/opentidehq/specifications) under `.github/` and `rfcs/`.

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
