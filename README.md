# opentide Specifications

This repository defines **normative opentide specifications** — not a documentation website.

| Content | Location |
|---------|----------|
| Normative specs | [`specs/`](specs/) |
| Canonical vocabularies | [`vocabularies/`](vocabularies/) |
| Conformance fixtures | [`fixtures/`](fixtures/) |
| Change proposals | [`rfcs/`](rfcs/) |

The [opentide](https://github.com/opentidehq/opentide) implementation consumes these specs. JSON Schema is generated from opentide's models; it is an artifact, not the source of truth.

Published reading experience (opentide.org) lives in a separate **website** repo. This repo is a versioned specification library for authors, maintainers, and agents.

## Quick links

- [Spec index](SPECS.md)
- [Governance & change process](GOVERNANCE.md)
- [Agent guide](AGENTS.md)
- [RFC 0001 — Authority model](rfcs/0001-authority-model.md)

## Versioning

There is no framework-wide version. A `spec-YYYY.MM.DD.N` tag names a state of `main`, not a version ([Tags](GOVERNANCE.md#tags)). Each spec carries its own `version` in frontmatter (e.g. `rule` 1.0). Object instances use semver in `metadata.version`; schema revisions use `metadata.schema` (e.g. `rule::1.0`).

## Acknowledgements

- **[Loghub](https://github.com/logpai/loghub)**, public system logs collected by the LogPAI team. We used its logs to improve our own modelling: to measure the log health check ([RFC 0047](rfcs/0047-visibility-check-and-sync.md)), and to find what [rule unit tests](rfcs/0046-rule-unit-tests.md) and the [visibility model](rfcs/0051-visibility-2.0.md) have to handle. No Loghub log is copied into this repository. Paper: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448), ISSRE 2023.

## License

Specifications are licensed under [CC-BY-4.0](LICENSE).
