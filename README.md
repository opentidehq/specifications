[![opentide specifications: One specification for every detection.](https://raw.githubusercontent.com/opentidehq/.github/main/assets/readme/specifications.svg)](https://opentide.org/docs/specifications/)

# opentide specifications

The normative specifications of [opentide](https://github.com/opentidehq/opentide): what a threat, an objective, a rule and each platform's block mean, field by field. opentide implements them.

[Read them on opentide.org](https://opentide.org/docs/specifications/) · [Index](SPECS.md) · [RFCs](rfcs/) · [How a change is made](GOVERNANCE.md)

![Three files. The threat Poisoned npm package in CI, the objective Stolen CI key in use, which names the threat, and the rule CI key used outside CI, which names the objective and holds a query for Sentinel and one for Splunk.](https://raw.githubusercontent.com/opentidehq/.github/main/assets/readme/chain.svg)

## Where to start

| To find out | Read |
| --- | --- |
| Which specifications exist, with their versions | [SPECS.md](SPECS.md) |
| What a [threat](specs/objects/threat-1.1.md), an [objective](specs/objects/objective-1.1.md) or a [rule](specs/objects/rule-1.1.md) holds | [`specs/objects/`](specs/objects/) |
| What a rule can say for a platform | [`specs/platforms/`](specs/platforms/) |
| How a query language is read | [`specs/languages/`](specs/languages/) |
| Why the framework is as it is | [`rfcs/`](rfcs/) |

## What is here

| Folder | Holds | Normative |
| --- | --- | --- |
| [`specs/`](specs/) | The requirements | Yes |
| [`vocabularies/`](vocabularies/) | The allowed values | Yes |
| [`fixtures/`](fixtures/) | Examples that conform, and examples that must fail | Checked in CI |
| [`lints/`](lints/) | The catalogue of lints, a page for each | Follows [linting](specs/linting.md) |
| [`rfcs/`](rfcs/) | The reasons behind the framework | No: where an RFC and a specification differ, the specification wins |

The JSON Schema that editors use is generated from opentide's models. It follows these specifications and is not a source for them.

## Versions

Each specification has its own `version`; there is none for the framework as a whole. An object says which revision it follows in `metadata.schema` (`rule::1.1`) and carries its own version in `metadata.version`. A `spec-YYYY.MM.DD.N` tag names a state of `main` ([Tags](GOVERNANCE.md#tags)).

## Contributing

Most changes correct or complete an existing specification, and need no RFC. [Three questions](GOVERNANCE.md#when-a-change-needs-an-rfc) decide. Agents start at [AGENTS.md](AGENTS.md). Before a pull request:

```bash
python3 scripts/validate.py
python3 -m unittest discover -s scripts -p 'test_*.py'
```

## The opentide project

| Repository | What it is |
| --- | --- |
| [opentide](https://github.com/opentidehq/opentide) | The CLI, the MCP server, the language server and the SDKs |
| [library](https://github.com/opentidehq/library) | Threats, objectives and rules anyone can reuse |
| [explorer](https://github.com/opentidehq/explorer) | An app to read a detection library and see its gaps |
| [vscode-extension](https://github.com/opentidehq/vscode-extension) | The workbench for VS Code, Cursor and other editors |
| [skills](https://github.com/opentidehq/skills) | What a coding agent should know before it writes a detection |
| [website](https://github.com/opentidehq/website) | [opentide.org](https://opentide.org): the docs, the blog and the changelog |

## Acknowledgements

- **[Loghub](https://github.com/logpai/loghub)**, public system logs collected by the LogPAI team. We used its logs to improve our own modelling: to measure the log health check ([RFC 0047](rfcs/0047-visibility-check-and-sync.md)), and to find what [rule unit tests](rfcs/0046-rule-unit-tests.md) and the [visibility model](rfcs/0051-visibility-2.0.md) have to handle. No Loghub log is copied into this repository. Paper: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448), ISSRE 2023.

## Licence

[EUPL-1.2](LICENSE). Third-party material keeps its own terms: see [NOTICE](NOTICE).
