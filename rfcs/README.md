# RFCs

An RFC proposes to extend or change the opentide framework: a new platform, language, object revision or subsystem, or a new rule that every platform follows. A change that makes an existing spec more correct, complete or sound is a spec update and has no RFC, even when it is breaking. [When a change needs an RFC](../GOVERNANCE.md#when-a-change-needs-an-rfc) has the test and examples.

## Process

[Governance](../GOVERNANCE.md#how-specifications-change) describes it. Agents follow the [change-spec](https://github.com/opentidehq/specifications/blob/main/.agents/skills/change-spec/SKILL.md) skill, which decides whether there is an RFC to write, and then [publish-rfc](https://github.com/opentidehq/specifications/blob/main/.agents/skills/publish-rfc/SKILL.md), with [platform-rfc](https://github.com/opentidehq/specifications/blob/main/.agents/skills/platform-rfc/SKILL.md) for a new platform. The [template](0000-template.md) has the header and the sections.

## Index

| RFC | Title | Status |
|-----|-------|--------|
| [0001](0001-authority-model.md) | Authority model and change process | accepted |
| [0002](0002-vocabulary-versioning.md) | Vocabulary identifier versioning and schema pins | superseded |
| [0003](0003-per-key-vocabulary-versioning.md) | Per-key vocabulary versioning and schema pins | accepted |
| 0004 | Sysdig Falco deployer (reserved by issue #8; never landed, superseded by [0014](0014-sysdig-falco-platform.md)) | superseded |
| [0005](0005-scoped-signal-entities.md) | Stage-scoped `signal.entities`, and one prefixing rule for every staged vocabulary | accepted |
| [0005](0005-sharing-system.md) | Sharing system and MISP connector | accepted |
| [0006](0006-sharing-ci.md) | Sharing on the production merge | accepted |
| [0007](0007-elastic-security-platform.md) | Elastic Security detection platform | accepted |
| [0008](0008-rule-reviewed-date.md) | Optional review date on detection rules | accepted |
| [0009](0009-machine-readable-vocabulary-contract.md) | A machine-readable vocabulary contract | accepted |
| [0010](0010-deployment-external-ids.md) | Deployment external ids | accepted |
| [0011](0011-signal-reuse.md) | Signal reuse across detection objectives | accepted |
| [0012](0012-rule-document-shape.md) | Rules should read like the other objects | accepted |
| [0013](0013-visibility-logsource-is-a-dataset.md) | A log source is a dataset, with its columns | accepted |
| [0014](0014-sysdig-falco-platform.md) | Sysdig Secure and Falco detection platform | accepted |
| [0015](0015-yara-language.md) | One YARA language across detection platforms | accepted |
| [0016](0016-bitdefender-gravityzone-platform.md) | Bitdefender GravityZone detection platform | accepted |
| [0017](0017-graylog-platform.md) | Graylog detection platform (native event definitions) | accepted |
| [0018](0018-exabeam-platform.md) | Exabeam New-Scale SIEM and the Exabeam Query Language | accepted |
| [0019](0019-google-secops-yara-l.md) | Google Security Operations and the YARA-L language | accepted |
| [0020](0020-yara-x-reference-language.md) | YARA-X 1.x is the reference YARA language | accepted |
| [0021](0021-defender-graph-beta-detection-rules.md) | Microsoft Defender on the Graph beta custom detection contract | accepted |
| [0022](0022-datadog-cloud-siem-platform.md) | Datadog Cloud SIEM and the Datadog search syntax | accepted |
| [0023](0023-backtesting-and-alert-budgets.md) | Backtesting and alert budgets | accepted |
| [0024](0024-drift-detection.md) | Drift detection: reconciling tenants with the repository | accepted |
| [0025](0025-exclusions-on-every-platform.md) | Exclusions on every platform | accepted |
| [0026](0026-typed-tenant-modifiers.md) | Typed tenant modifiers | accepted |
| [0027](0027-datadog-live-tenant-corrections.md) | Datadog 1.0 corrections from a live organisation | accepted |
| [0028](0028-sysdig-live-tenant-corrections.md) | Sysdig 1.1, corrected from a live tenant | accepted |
| [0029](0029-falco-definitions.md) | Falco definitions: an organisation's macros and lists as tenant configuration | accepted |
| [0030](0030-splunk-2.0-saved-searches.md) | Splunk 2.0: the saved search as Splunk shows it | accepted |
| [0031](0031-datadog-third-party-sequence-scheduled-rules.md) | Datadog 1.2: third-party, sequence, and scheduled rules, and rule references | accepted |
| [0032](0032-carbon-black-one-rule-one-report.md) | Carbon Black Cloud 1.4: one rule, one report; the block's `report` key removed | accepted |
| [0033](0033-splunk-search-macros.md) | Splunk search macros: maintained, deployed, and used to validate rules | accepted |
| [0034](0034-deploy-verification.md) | Deploy verification: read each rule back after a deploy writes it | accepted |
| [0035](0035-sentinelone-s1ql-language.md) | SentinelOne: S1QL 2.0 is the language of a STAR rule query, and a `system: sentinel_one` hunt is PowerQuery | accepted |
| [0036](0036-sigma-language.md) | Sigma language and its HarfangLab dialect | accepted |
| [0037](0037-rapid7-siem-leql.md) | Rapid7 SIEM and the LEQL language | draft |
| [0038](0038-wiz-defend-platform.md) | Wiz Defend threat detection rules: cloud event filters and runtime sensor rules | draft |
| [0039](0039-environments-and-reconciled-releases.md) | Release management as code: environments, one release field, reconciled deploys | draft |
| [0040](0040-query-contracts.md) | Query contracts and trace folding: a rule states what its query must detect, and opentide proves it | accepted |
| [0041](0041-pull-request-staging.md) | Pull-request staging on every platform: adoption by marker and the inflight id record | accepted |
| [0042](0042-harfanglab-sources-and-yara-ids.md) | HarfangLab source ids per kind, and YARA files adopted by marker (a spec update, now in [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md)) | superseded |
| [0043](0043-harfanglab-rule-block-corrections.md) | HarfangLab 6.3 rule block corrections: OR groups, event log services, null and number values, rule name length, structured YARA on several systems, blocking only when stable (a spec update, now in [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md)) | superseded |
| [0044](0044-evasion-lints.md) | Evasion lints: find the bypasses a detection query leaves open, in every query language | accepted |
| [0045](0045-detection-mir.md) | The detection MIR: one small language that every detection query lowers to | accepted |
| [0046](0046-rule-unit-tests.md) | Rule unit tests: a rule lists sample logs and the alerts they must raise, and opentide checks them offline and live | draft |
| [0047](0047-visibility-check-and-sync.md) | Visibility check and dataset sync: find the rules a stopped or changed log made blind, and keep the workspace in step with the tenant | draft |
| [0048](0048-linting.md) | Linting: levels, groups, team settings, and lints that find rules that cannot fire | accepted |
| [0049](0049-threat-model-2.0.md) | Threat model 2.0: procedures, relations to anything with an id, and a STIX 2.1 export | draft |
| [0050](0050-objective-model-2.0.md) | Objective model 2.0: approaches that say what they detect, inside a scope the objective sets, and entities that every rule maps in one form | draft |
| [0051](0051-visibility-2.0.md) | Visibility 2.0: a folder of short files, and datasets that say which records they hold | draft |
| [0052](0052-threat-simulation.md) | Threat simulation: run a threat's procedures on test machines over SSH, and check which rules would have caught them | draft |
| [0053](0053-configuration-and-repository-versions.md) | Configuration and repository versions: every configuration file names its schema, and `.opentide/opentide.lock` names the opentide a repository uses | draft |

## Numbering

- Use four-digit zero-padded numbers: `0002`, `0003`, …
- Filename: `NNNN-short-kebab-title.md`
- A number is never reused. An RFC that is retired keeps its file, with status `superseded` and links to the text that replaced it
- `0000-template.md` is the template only — not a live proposal
