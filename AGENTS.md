# Agent guide: opentide specifications

The normative specs of [opentide](https://github.com/opentidehq/opentide). This file is the map; the process and its reasons are in [GOVERNANCE.md](GOVERNANCE.md).

## Before you change anything

**Follow the [change-spec skill](.agents/skills/change-spec/SKILL.md).** Its first step decides between the two kinds of change, and most mistakes here came from skipping it:

- **A spec update** makes an existing spec more correct, complete or sound. It is the default, also when it is breaking, large, or closes many issues. It has no file in `rfcs/`.
- **An RFC** extends or changes the framework. [Three questions](GOVERNANCE.md#when-a-change-needs-an-rfc) decide, and nothing else does: not the word "RFC" in an issue, a brief or a branch name.

| Task | Skill |
|------|-------|
| Any change to `specs/`, `vocabularies/`, `fixtures/` or `lints/`, and the review of one | [change-spec](.agents/skills/change-spec/SKILL.md) |
| Writing an RFC, or accepting or retiring one | [publish-rfc](.agents/skills/publish-rfc/SKILL.md) |
| An RFC that adds a platform or a new major revision of its block | [platform-rfc](.agents/skills/platform-rfc/SKILL.md) |

## Where things are

| Path | What it is |
|------|------------|
| [SPECS.md](SPECS.md) | The index: every spec, its version and status. Start here |
| `specs/` | The requirements, with the RFC 2119 keywords. Canonical |
| `vocabularies/` | Allowed values. Canonical data ([format](specs/vocabularies/format.md)) |
| `fixtures/` | Examples that conform and examples that must fail, checked by `scripts/` |
| `lints/` | The lint catalogue and its pages ([linting](specs/linting.md)) |
| `rfcs/` | Why the framework is as it is. Not normative: where an RFC and a spec differ, the spec wins |

opentide implements the specs, never the reverse. Its models and the JSON Schema it generates are not a source for a requirement. Read opentide's source only to check a fact.

## Checks

```bash
python3 scripts/validate.py
python3 -m unittest discover -s scripts -p 'test_*.py'
```

CI runs both, and the website's own check of these pages. Test modules are independent, so they can run in parallel.

## Rules

- **Tracking is public GitHub only.** Never use Linear for opentide, also when a Linear tool is available. Issues about the specs are here, implementation is in opentidehq/opentide. Every issue is booked against a milestone when it is filed: here, the opentide release that implements it (`opentide 1.5.0`).
- **Version each spec on its own.** There is no framework version. Never create, move or delete a `spec-*` tag: [CI does](GOVERNANCE.md#tags).
- **Never delete a spec file.** A new object revision is a new file beside the old one, which stays normative until it is [deprecated by a decision of its own](specs/versioning.md#superseded-and-deprecated).
- **Every spec has the same sections, in this order:** Summary, Requirements, Definition, Relationships, Defaults & overrides, Examples, History. Its frontmatter has `spec`, `version`, `status` (`draft`, `normative` or `deprecated`), and `schema_id` when there is one.
- **Every platform deploys to a staging tenant from a pull request.** Its spec has a [pull-request staging](specs/deployment-state.md#pull-request-staging) section, and a new platform is not done without it.
- **Keep out** detection content, opentide code, how-to guides, and any website build.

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
