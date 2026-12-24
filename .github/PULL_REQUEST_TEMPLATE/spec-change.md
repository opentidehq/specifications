## Summary

<!-- What spec change does this PR make and why? -->

## RFC

<!-- Most changes are spec updates. The test: GOVERNANCE.md, "When a change needs an RFC" -->

- [ ] Spec update, no RFC
- [ ] Extends or changes the framework, RFC: rfcs/NNNN-*.md
- [ ] Breaking: marked **Breaking** in `CHANGELOG.md`, with what a user has to do

## Specs updated

<!-- List spec files changed, e.g. specs/objects/rule-1.0.md -->

## Checklist

- [ ] Spec frontmatter `version` bumped where appropriate
- [ ] Breaking changes to an object schema use a new spec file; old file marked `deprecated` (not deleted)
- [ ] `fixtures/` updated for changed object specs
- [ ] `SPECS.md` index updated
- [ ] `CHANGELOG.md` entry added per affected spec
- [ ] Vocabulary TOML validates against `schemas/vocabulary.schema.json` (if vocab changed)
- [ ] No site build tooling added (MkDocs, Nextra, etc.)

## opentide follow-up

<!-- Link a GitHub issue or PR in opentidehq/opentide. Never Linear — opentide tracking is public GitHub only. -->
