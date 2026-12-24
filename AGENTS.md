---
title: Agent guide
description: How AI agents should read, propose, and apply opentide normative specifications.
---

<Callout type="info">
This guide targets contributors to the [specifications](https://github.com/opentidehq/specifications) repository. Detection engineers reading [opentide.org](https://opentide.org) should start with [Specifications](/docs/specifications/) and [Usage](/docs/usage/).
</Callout>

# Agent guide — opentide specifications

Instructions for AI agents working in this repository.

## Tracking (mandatory)

opentide work is **public GitHub only**. Never create, update, comment on, or otherwise use Linear issues, projects, or documents for opentidehq work — even if a Linear MCP server is available in the agent environment.

Canonical trackers:

- Specs, RFCs, and governance: [opentidehq/specifications](https://github.com/opentidehq/specifications)
- Implementation: [opentidehq/opentide](https://github.com/opentidehq/opentide)

Open a GitHub spec-change issue (see `.github/ISSUE_TEMPLATE/spec-change.yml`) before an RFC or a spec update. Implementation follow-up belongs in `opentidehq/opentide` issues. Do not mirror opentide tickets into Linear.

## Authority model

1. **Specs in `specs/` are canonical.** Normative requirements live in markdown with RFC 2119 keywords (MUST, SHOULD, MAY).
2. **Vocabularies in `vocabularies/` are canonical data.** Do not override vocabulary files via client configuration; extend via `schema.toml` in opentide workspaces only.
3. **Fixtures in `fixtures/` are conformance examples.** When changing object specs, update matching fixtures.
4. **opentide implements specs.** Pydantic models and generated JSON Schema follow this repo — not the reverse.
5. **No site build here.** Do not add MkDocs, Nextra, or publishing pipelines to this repo.

## Read order

When answering questions or implementing spec changes:

1. [SPECS.md](SPECS.md) — find the active spec version and path
2. Relevant file under `specs/` — normative requirements
3. [GOVERNANCE.md](GOVERNANCE.md) — authority model and change process (canonical)
4. `rfcs/` — accepted proposals kept for provenance (not normative; GOVERNANCE supersedes)
5. `fixtures/` — concrete YAML examples
6. `vocabularies/` — enum data referenced by specs
7. opentide source — implementation reference only when verifying accuracy

## RFC or spec update

**Decide this first, and expect the answer to be a spec update.** An RFC extends or changes the framework: a new platform, language, object type, subsystem or workspace file; a new object schema revision or a new major revision of a platform's block or a workspace file; or a new rule that every platform or object follows. Making an existing spec more correct, complete or sound is a spec update, even when it is breaking, large, or closes many issues. The test, with examples, is [GOVERNANCE.md](GOVERNANCE.md#when-a-change-needs-an-rfc).

A fix to one platform's spec is never an RFC. RFCs 0042 and 0043 made that mistake for HarfangLab and were retired.

For a spec update: open or find the GitHub issue, edit the spec, bump its `version`, add a History row, update the fixtures, `SPECS.md` and `CHANGELOG.md`, and mark a breaking change **Breaking** with what the user has to do. Do not write a file in `rfcs/`.

## RFC workflow

For a change that needs an RFC:

1. Read the user's **GitHub** issue or request (never Linear)
2. Check [rfcs/](rfcs/) for related accepted RFCs
3. Use the [publish-rfc skill](.agents/skills/publish-rfc/SKILL.md) or copy [rfcs/0000-template.md](rfcs/0000-template.md)
4. Number the RFC sequentially (next after highest existing number)
5. In that same PR, update the specs, fixtures, `SPECS.md`, and `CHANGELOG.md` the RFC names. Defer those edits only when the user explicitly asks for an RFC draft and no schema or object changes.
6. Reference the RFC number in the PR description

Breaking object schema changes: create a new spec file (`rule-1.1.md`), mark the old file `status: deprecated`, do not delete it.

### Platform RFCs

An RFC that adds a platform, or opens a new major revision of a platform's block, MUST follow the [platform-rfc skill](.agents/skills/platform-rfc/SKILL.md) and carry `- **Type:** platform` in its header. Linking to the spec is not enough: the RFC itself shows

- the complete block with every key filled in (equal to the complete fixture), and a minimal block;
- a field table: key, type, required, default, allowed values, vendor property, notes;
- every validation code with its trigger, message, failing example, and fixture;
- the exact vendor request for the complete block (equal to its golden), and the YAML-to-wire mapping;
- tenant setup and authentication, and the deploy lifecycle per status, with retries and the plan, dry run, and `--json` rows;
- pull-request staging: how a pull-request run finds a rule it created earlier without the deployment shard (the marker and the listing call), records the id in the inflight id record, and removes its staging copy when the pull request closes unmerged. Every platform MUST deploy to a staging tenant from a pull or merge request ([deployment-state](specs/deployment-state.md#pull-request-staging));
- research with dated sources, the upgrade path, unresolved questions with the position taken, and a test plan.

`scripts/test_rfc_platform_checklist.py` fails CI when a platform RFC lacks one of these.

## Spec file template

Every spec under `specs/` uses this structure:

```yaml
---
spec: <name>
version: "1.0"
schema_id: <family::major.minor>   # when applicable
status: normative                  # draft | normative | deprecated
supersedes: null
---
```

Sections (fixed order): Summary, Requirements, Definition, Relationships, Defaults & overrides, Examples, History.

## Forbidden actions

- **Do not** treat generated JSON Schema as the spec source of truth
- **Do not** add `docs/` for normative content (use `specs/`)
- **Do not** add MkDocs, Nextra, or website build tooling
- **Do not** commit detection content or opentide implementation code here
- **Do not** edit vocabulary files in client `.opentide/configurations/` — canonical copies live in `vocabularies/`
- **Do not** invent a framework version — version each spec independently
- **Do not** create, move or delete a `spec-*` tag: CI tags `main` ([GOVERNANCE.md](GOVERNANCE.md#tags))
- **Do not** write an RFC for a correction to an existing spec, and do not merge a change that [needs one](GOVERNANCE.md#when-a-change-needs-an-rfc) without it
- **Do not** delete deprecated spec files — mark `status: deprecated` instead
- **Do not** use Linear (issues, comments, projects, documents) for opentide work. Tracking is public GitHub only.

## Vocabulary sync

Canonical `.vocab.toml` files live here. opentide copies them at build into `data/vocabulary/`. Sync direction: **specifications → opentide**. Document the interface in [specs/vocabularies/format.md](specs/vocabularies/format.md).

After changing a vocabulary or a pin manifest, run `python3 scripts/vocabulary_index.py` and commit `vocabularies/index.json` with it. Adding or removing a file also changes [the catalog](specs/vocabularies/catalog.md). `scripts/validate.py` fails on both.

## Design artifacts

Any page, deck, diagram or design artifact made for opentide (an RFC's design summary, a release
page, an explainer) uses the **opentide design system**: the Claude artifact titled `opentide`
(Design System type, slug `1e1a298c-b234-45f3-9fd7-534078cace67`), unified from opentidehq/website,
explorer and presentations. Read its `project/README.md`, `project/alignment.md`,
`project/tokens.json` and `project/components/bundle.css` before writing, and build on them:

- Tokens under their own names (`--tide-ink`, `--tide-accent`, `--radius-panel`, …), generated from
  `tokens.json`, and the component classes of `bundle.css` verbatim (`.tide-panel`, `.tide-code`,
  `.tide-tag`, `.tide-segment`, `.tide-section-label`, `.tide-pill`, `.tide-btn-*`).
- **Light = white + Reflex Blue, dark = black + EU Yellow**, both through `tide-accent`; never yellow
  on white. Real artefacts (YAML, queries, JSON) sit on deep-tide code panels in both themes.
- Inter for prose, JetBrains Mono for machine text and labels; no display font. Chapters alternate
  `tide-bg` and `tide-band` under a lowercase mono section label (`02 — the ontology`).
- Write *opentide* in lowercase, headings as plain statements in sentence case, no emoji, no
  uppercase tracked eyebrows, no coloured left-border cards; label sample content *illustrative*
  and cite the source in the footer.

## Issue and PR templates

- Issues: [.github/ISSUE_TEMPLATE/spec-change.yml](.github/ISSUE_TEMPLATE/spec-change.yml)
- PRs: [.github/PULL_REQUEST_TEMPLATE/spec-change.md](.github/PULL_REQUEST_TEMPLATE/spec-change.md)

## llms.txt

See [llms.txt](llms.txt) for a machine-readable index of spec paths and governance links.
