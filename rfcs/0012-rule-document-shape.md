# RFC 0012: Rules should read like the other objects

- **RFC:** 0012
- **Title:** Rules should read like the other objects
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-09-30
- **Revised:** 2026-12-23, revision 7: read again against fourteen platforms and RFCs 0026 to 0043, and every open question decided
- **Accepted:** 2026-12-23
- **Issue:** [opentidehq/specifications#24](https://github.com/opentidehq/specifications/issues/24)
- **Specs:** [rule-2.0](../specs/objects/rule-2.0.md) (new), [versioning](../specs/versioning.md) 1.3, [platforms](../specs/platforms/index.md) 1.31, [validation](../specs/validation.md) 1.50
- **Implementation:** not started; no opentide release registers `rule::2.0`

## Summary

A threat file keeps its content in a `threat` block, and an objective file in an `objective` block. A rule file has neither: its content is spread over the root, a `configurations` wrapper, and a `response.procedure` tree that mixes alert severity, team, prose and hunt queries.

A `rule::2.0` file is an identity (`name`, `metadata`, `references`) and one `rule` block:

- **What it detects:** `description`, `requirements`, `mitre_attack`.
- **When it is wrong:** `fidelity`, with false positives and blind spots as structured entries.
- **How to judge its alerts:** `analysis`, ordered steps for a person or an agent, each with the searches that answer it and what each answer means.
- **How it runs:** `detection`, one block per platform, each with its own `enabled`, `status` and `alert_severity`.

The payload of every platform block is unchanged. `rule::1.0` and `rule::1.1` stay valid, supported and not deprecated. One explicit command moves a file.

[rule-2.0](../specs/objects/rule-2.0.md) is the contract, and can be built from without this document. This RFC gives the reasons.

## Motivation

**Three shapes.** Threats and objectives put their content in a block named after the object. Rules do not.

**Operational state in two places.** Deploy reads `configurations.<platform>.status`, which every block must set. A root `status` also exists, and sharing reads it only when no enabled block has one. Severity is split three ways:

- Eleven of the fourteen platforms have a severity or priority field of their own in the payload: Sentinel and Microsoft Defender (`alert.severity`), SentinelOne (`details.severity`), CrowdStrike, Elastic, Bitdefender, Exabeam and Google SecOps (`severity`), Sysdig and Graylog (`priority`), and Datadog (`cases[].severity`). Each falls back to `response.alert_severity`.
- Carbon Black Cloud and HarfangLab read `response.alert_severity` directly, and Splunk does outside `trigger.severity`.
- MISP's threat level reads a third value, the root `severity`.

A rule is not "High". Its Sentinel analytics rule can be High while its noisier Splunk search is Low.

**Three technique policies.** Some platforms send the block's list, else the inherited one. Elastic, Exabeam, Sysdig, Google SecOps, Datadog, Graylog, Bitdefender and Splunk's correlation searches unite the rule's list with the inherited one. MISP sends the rule's list only. Threats and objectives call the field `mitre_attack`.

**One link, one target.** `detection_model` holds one UUID. A rule that implements two signals, possibly of two objectives, cannot say so. Signal reuse ([RFC 0011](0011-signal-reuse.md)) made that common: a signal now serves several objectives.

**A response that is a bag.** `response` holds deployment data (`alert_severity`), routing (`responders`), a playbook link, free prose, and `searches`. A search has no question it answers, no inputs and no time window, cannot be run by name, and is not tied to the alert it serves.

**Nowhere to say when a rule is wrong.** The Elastic and HarfangLab blocks each grew a `false_positives` list of strings. No other platform has a place for them, and blind spots have none at all.

**"Configuration" means two things:** the workspace's TOML under `.opentide/configurations/`, and the per-platform detection inside a rule. Since revision 6 the first has grown: tenant modifiers ([RFC 0026](0026-typed-tenant-modifiers.md)), Falco macros and lists ([RFC 0029](0029-falco-definitions.md)) and Splunk macros ([RFC 0033](0033-splunk-search-macros.md)) are all configuration of a platform, beside a rule key of the same name.

## Research

How established practice places these concerns, and what this RFC takes from each:

| Source | Where investigation searches live | False positives and blind spots | Taken here |
|---|---|---|---|
| [Splunk Enterprise Security](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.6/investigations/investigate-findings-using-drilldown-searches-and-dashboards-in-splunk-enterprise-security) detections | In the detection: `drilldown_searches`, a list of a name, a search and an earliest and latest offset around the finding's time, with `$field$` tokens from the finding. Since ES 8.1, two drilldowns of one detection cannot share a name. | `known_false_positives` (text) in the content's detection YAML | Searches belong to the rule, attached to its alert. They have a unique name, parameters bound from the alert, and a time window around it. |
| [Elastic Security](https://www.elastic.co/docs/solutions/security/detect-and-alert/write-investigation-guides) rules | In the investigation guide (`note`): query buttons (`!{investigate{…}}`) whose values come from alert fields (`{{kibana.alert.…}}`) | `false_positives` (list of strings) | Searches sit inside the analysis guidance, and their inputs come from the alert. |
| [Palantir's ADS framework](https://github.com/palantir/alerting-detection-strategy-framework) | Response is a section of the detection strategy | "Blind Spots and Assumptions", "False Positives", and "Validation" are separate sections that must be complete before production | A parent block for how far to trust the rule, and the analysis as part of the rule |
| [RE&CT](https://github.com/atc-project/atc-react) (Atomic Threat Coverage) | Response actions grouped by incident-response stage (preparation, identification, containment, eradication, recovery, lessons learned). Detection rules link to response playbooks. | — | Not taken: containment and recovery are incident response, which playbooks own, not a rule |
| Sigma | none | `falsepositives` (list of strings) | — |

The pattern is consistent. A rule's searches are run because the rule fired, take the alert's values as input, and answer a question about that alert. They belong in the rule's analysis guidance, attached to the question they answer. What happens after the alert is confirmed (containment, eradication, recovery) is incident response, owned by playbooks, not by the rule. Proactive hunts, run without an alert, are not part of a rule either. They stay with the objective's signals (`examples`) or a future hunting object, and are out of scope here.

## Detailed design

### The document

```yaml
name: LSASS memory read by an unsigned process
metadata:
  uuid: 00000000-0000-4000-8003-000000000201
  schema: rule::2.0
  version: 3
  created: "2026-01-12"
  modified: "2026-11-20"
  reviewed: "2026-11-20"
  tlp: amber
  contributors: [Detection Engineering]
references:
  public:
    1: https://attack.mitre.org/techniques/T1003/001/
rule:
  description: |
    An unsigned process opens a handle to lsass.exe with VM_READ access.
  requirements:
    - 00000000-0000-4000-8099-000000000001
  mitre_attack: [T1003.001]
  fidelity:
    false_positives:
      - name: Backup and endpoint agents
        description: Backup software and some EDR agents read LSASS memory on a schedule.
        frequency: common
        identify: The process is signed by the vendor and runs from its install directory.
        tuning: Excluded per tenant by signer.
    blind_spots:
      - name: Access through a signed vulnerable driver
        description: A kernel driver reads LSASS memory without opening a process handle.
        kind: evasion
        mitigations: [Execution Prevention]
  analysis:
    responders: soc-l2
    playbook: https://playbooks.example.org/credential-theft
    summary: |
      A process read LSASS memory. Most alerts are backup or EDR agents: rule those out first.
    steps:
      - question: Is the reading process a known agent?
        guide: Check who signed the process and where it runs from.
        searches:
          - name: Signer and path of the reader
            platform: microsoft_defender
            parameters:
              device: Host::Hostname
              process: Host::Process
            window: { before: PT1H, after: PT15M }
            query: |
              DeviceProcessEvents
              | where DeviceName == {{device}} and FileName == {{process}}
              | project Timestamp, FolderPath, ProcessVersionInfoCompanyName, InitiatingProcessFileName
        verdicts:
          benign: Signed by a backup or EDR vendor, running from its install directory.
          malicious: Unsigned, or running from a user-writable path.
        false_positive: Backup and endpoint agents
      - question: Did the same binary run on other hosts?
        searches:
          - name: Same binary elsewhere
            platform: microsoft_defender
            parameters:
              sha256: Host::File Hash
            window: { before: P7D }
            query: |
              DeviceProcessEvents
              | where SHA256 == {{sha256}}
              | summarize count() by DeviceName
        verdicts:
          suspicious: Other hosts ran it in the last week.
  detection:
    sentinel:
      enabled: true
      status: STAGING
      alert_severity: High
      query: |
        DeviceEvents
        | where ActionType == "OpenProcessApiCall"
        | where FileName =~ "lsass.exe"
      scheduling:
        frequency: PT1H
        lookback: PT2H
      alert:
        title: LSASS memory read
        suppression: false
    splunk:
      enabled: true
      status: DEVELOPMENT
      alert_severity: Medium
      query: |
        index=edr EventCode=10 TargetImage="*lsass.exe"
```

| Part | Question it answers | `rule::2.0` | `rule::1.x` |
|---|---|---|---|
| Identity | Which object is this? | root: `name`, `metadata`, `references` | the same |
| Intent | What does it detect, and why? | `rule.description`, `rule.requirements`, `rule.mitre_attack` | root `description`, `techniques`, `detection_model` |
| Fidelity | When is it wrong, and what can it not see? | `rule.fidelity` | none |
| Analysis | Is this alert real? | `rule.analysis` | `response`, `response.procedure` |
| Implementation | How is it expressed on each platform? | the payload of `rule.detection.<platform>` | `configurations.<platform>` |
| Operation | Is it live, where, and how loud? | the envelope of `rule.detection.<platform>` | root `status` and `severity`, `response.alert_severity`, block `status` |

`metadata` stays at the root and not inside `rule`, unlike the sketch in the issue: every family has it there, and the schema is chosen from it before the rest is read.

### Envelope and payload

A platform block is an envelope that the rule revision defines and a payload that the platform's schema defines, both directly in the block. The envelope can change with the rule without touching fourteen platform schemas, and a platform schema can change without a new rule revision.

They share one set of keys, so their names must never meet. That is why the envelope's severity is `alert_severity` and not `severity`, as revision 6 had it. Five payloads have a root `severity`: Bitdefender and Google SecOps with other values, Exabeam in lower case with `none`, Elastic as a value or a mapping, CrowdStrike on the same scale. With one key for both, `severity: High` in a Bitdefender block could not say which it is, and an Elastic mapping would leave the required envelope field without a value. Renaming the payload's key instead would change platform schemas, which this RFC does not do. `alert_severity` is also the name of its vocabulary, and the name it has on 1.x.

### Everything that reads a rule

The platform specs and most lifecycle specs name `rule::1.x` paths. Editing each of them to name both would double every sentence and break again at the next revision. [Platforms](../specs/platforms/index.md#where-a-rule-revision-puts-each-field) has one table instead, from the 1.x path to the 2.0 place, that all of them are read through. Versioning requires the same of an implementation: one reader per family that answers from the declared revision.

What the changes since revision 6 mean here:

| Change | Effect on `rule::2.0` |
|---|---|
| Datadog, the fourteenth platform ([RFC 0022](0022-datadog-cloud-siem-platform.md)) | `alert_severity` feeds a case with no `severity`; its `message` takes the rendered analysis; its searches are in Datadog search syntax |
| Typed modifiers ([RFC 0026](0026-typed-tenant-modifiers.md)) | Their paths are payload paths, the same in every revision, so one modifier serves both. `alert_severity` is protected. |
| Splunk macros, Falco macros and lists (RFC 0029, [RFC 0033](0033-splunk-search-macros.md)) | None: tenant configuration, resolved from the payload's query. The Falco object family was withdrawn, so a rule has no Falco object to refer to. |
| S1QL, and PowerQuery for hunts ([RFC 0035](0035-sentinelone-s1ql-language.md)) | A search on `sentinel_one` is PowerQuery |
| Languages of the other platforms | The table of search languages in [rule-2.0](../specs/objects/rule-2.0.md#searches). Sysdig and Bitdefender have none. |
| Drift, deploy verification, backtests ([RFC 0024](0024-drift-detection.md), [RFC 0034](0034-deploy-verification.md), [RFC 0023](0023-backtesting-and-alert-budgets.md)) | They compare the payload and what is sent for it. A write-back edits the place the file's revision has. A backtest's `conditions.severity` reads the block's `alert_severity`. |
| Pull-request staging ([RFC 0041](0041-pull-request-staging.md), draft; its rules are in the normative deployment specs) | None. Markers, inflight id records and shards are keyed by `metadata.uuid` and platform, and none holds the document's revision. Migrating a rule in a pull request updates its staging copy; it neither creates nor retires one. |
| Chaining relations 2.0 ([RFC 0009](0009-machine-readable-vocabulary-contract.md)) | None: threats only. The pins name `att&ck::1.2`, as every other current revision does. |
| Rule UUIDs of version 1 to 8 | The same rule for `rule::2.0` |

## Decisions at acceptance

Each question revision 6 left open, and each fault found while reading it again.

| # | Question | Decision | Reason |
|---|---|---|---|
| 1 | The name of the parent block | `fidelity` | It says both halves: firing on benign activity and staying silent on malicious. `limitations` reads as an apology for the rule, and `assessment` is too near `analysis`. |
| 2 | A `fidelity.validation` list of tests | Not in 2.0 | A list that a person writes and nothing checks goes stale. Backtests (RFC 0023) and query contracts ([RFC 0040](0040-query-contracts.md)) are the checked form. Adding a key later is additive. |
| 3 | Steps that branch | No | An ordered list with decisive verdicts covers how alerts are triaged. A graph needs cycle checks and a renderer, and belongs to a playbook tool. |
| 4 | The place of the playbook link | `rule.analysis.playbook` | It is the hand-off once an alert is confirmed. The keys of `references.internal` are the author's own, so a migration into `references.internal.playbook` could overwrite one, and no tool could rely on it. |
| 5 | Splunk drilldowns from searches | MAY, and the block's own `drilldown` wins | How `$field$` tokens are quoted in a drilldown is not verified on a tenant, and a wrong quoting would break the parameter rule. |
| 6 | `metadata.reviewed` on other families, `criticality` of threats | Out of scope | They are other families' revisions. |
| 7 | The severity's key | `alert_severity` | [Envelope and payload](#envelope-and-payload) |
| 8 | Order of inherited techniques | The objective's, then its threats' | Revision 6 said the threats' only when the objective has none. RFC 0011 and opentide unite them. 2.0 changes which list wins, not what is inherited. |
| 9 | `mitigations` by id or by name | By `name` | The `mitigations` vocabulary is keyed by name. The `M1038` of revision 6 was invalid. |
| 10 | `frequency` and `kind` as vocabularies | Closed lists in the spec | A pin never moves inside a revision, so a vocabulary of three words could not grow without a new revision anyway. |
| 11 | `platforms` on blind spots | Added | False positives have it, and a gap is as often one platform's. |
| 12 | When `analysis` is empty | When none of its fields is set | Revision 6 asked for a summary or steps, which refused a migrated rule with only `responders`. |
| 13 | One pin row per platform | One row with `*` | A new platform would otherwise edit the table of a published revision, and a plugin's platform could never have a row. |
| 14 | Placeholders in the text of a query | `{{name}}` is always a placeholder; an undeclared one is an error; a value goes in as one literal or the search does not run | Guessing which braces are text would let an undeclared input reach a tenant. The values come from an alert, so an attacker can choose them. |
| 15 | Names of the codes | One meaning per code | `duplicate_signal` is RFC 0011's, for a binding, so a repeated entry here is `rule_signal_duplicate`. The two language faults are the existing `search_language`. |
| 16 | 1.x after 2.0 ships | Superseded, not deprecated | Deprecation starts a clock. It is decided once the migration has been used on real repositories. |

Kept from earlier reviews: the link is one `signals` list; `enabled` stays on blocks; searches belong to the question they answer; blocks are grouped under `rule.detection`; sharing counts enabled blocks of platforms the workspace has not enabled; a new file is written in the newest registered revision.

The issue names the pins `rule.severity`, `rule.techniques` and `rule.response.*`. Those fields do not exist in the accepted shape. Their pins are on `rule.detection.*.alert_severity` and `rule.mitre_attack`.

## How this meets RFC 0039 and RFC 0040

Two other RFCs change rules too. `rule::2.0` is specified so that neither needs a second structural break.

### RFC 0039: environments and releases

[RFC 0039](0039-environments-and-reconciled-releases.md) (draft) replaces a block's `status` with `release` and `active`, and removes the root `status`, in a `rule::1.2`. It would ship as opentide 2.0.0.

- **What it changes is one group of keys.** `rule::2.0` names `enabled`, `status` and `tenants` the deployment fields, and leaves their meaning to [deployment](../specs/deployment.md). RFC 0039 replaces a field of that group. No key moves, and nothing outside the group changes. The root `status` it removes is already absent here.
- **The names are free.** `release` and `active` are reserved in every block, for platforms and plugins too.
- **A revision is fixed only by the release that registers it** ([versioning](../specs/versioning.md#when-a-revision-is-fixed)). Until then it may be amended in place, and an implementation must not register it while an open RFC still changes one of its fields.

So opentide MUST NOT register `rule::2.0` in a release until RFC 0039 is accepted or withdrawn:

| RFC 0039 | `rule::2.0` | What an author sees |
|---|---|---|
| accepted before the registration | Its acceptance amends `rule::2.0` in place: `release` and `active` for `status` | One move, from 1.x to a 2.0 without `status`. No file ever holds a 2.0 `status`. |
| withdrawn, or rejected | Registered as it stands | One move |
| accepted after the registration, because the maintainers register 2.0 first and reopen the question later | The next minor revision replaces the field in the same place | One move, then a replacement of one key per block |

`rule::1.2` stays RFC 0039's to decide. With the first row it is the small step for authors who keep the 1.x layout. `opentide migrate` applies both rewrites in one run, since each is a function of the document.

### RFC 0040: query contracts

[RFC 0040](0040-query-contracts.md) (accepted) adds `rule.contract`, a `contract` on each block, and `when` on the entries of `fidelity`, in a `rule::2.1`. All are optional, so a `rule::2.1` file is a `rule::2.0` file with another `metadata.schema`. Three things here make that hold:

- `contract` is reserved under `rule` and in every block.
- Entries of `fidelity` have a unique `name`, which a contract refers to, and `blind_spots` already has the `platforms` that a contract reads.
- The block's severity is `alert_severity`.

This RFC proposed `rule.signals`, the word the objective had. RFC 0040 renamed it before any release registered the revision: the field is `rule.requirements`, `rule_signal_duplicate` is `rule_requirement_duplicate`, `signal_covered_by_objective` is `requirement_covered_by_objective`, and the entries belong to [`objective::2.0`](../specs/objects/objective-2.0.md) ([specifications#307](https://github.com/opentidehq/specifications/issues/307)). Some of the reasoning in this RFC still uses the first names.

## Pins and the companion change in opentide

`["rule::2.0"]` joins [schemas/pins/rule.toml](../schemas/pins/rule.toml). No vocabulary is added.

opentide compares its bundled pins with this repository table by table (`cargo xtask vocab sync --check`, `xtask/src/vocab/sync.rs`). A table that is here and not there is reported as `schema revision missing in bundled pins`, so its check fails from the merge of this change until `cargo xtask vocab sync` is run there and committed. That sync is safe before any implementation: the table is data that no registered revision reads, as `objective::1.1` once was.

## Migration

[rule-2.0](../specs/objects/rule-2.0.md#migration) specifies the rewrite, case by case, with goldens in [fixtures/migration/rule-2.0/](../fixtures/migration/rule-2.0/). The choices behind it:

- **Nothing is guessed.** A search whose `system` is no platform, an Elastic search with no language, a query with text that would become a placeholder, and one platform in both wrappers are left for a person, and the file is not written.
- **Nothing is lost in silence.** Containment prose goes to the end of the summary under its own heading. Fields with no place are reported.
- **Deploys stay the same where they can.** A rule with no `response.alert_severity` gets, on each block, the severity that platform sends today, which differs by platform. The remaining differences (united technique lists, the rendered analysis, HarfangLab's level override, CrowdStrike's comment) are listed for each file.

`scripts/test_rfc_0012.py` migrates every valid `rule::1.x` fixture of this repository, on all fourteen platforms, and checks that the payload is unchanged and valid.

### Order in opentide

1. Sync the pins, with this change.
2. The version-neutral reader, with 1.x behind it. No behaviour changes.
3. The `rule::2.0` model, validation, compilers, sharing, coverage, documentation, language server and generated artifacts, not registered.
4. `opentide migrate` for rules, and `new` for the new revision.
5. Register `rule::2.0`, once RFC 0039 is accepted or withdrawn.

## Drawbacks

- Two layouts exist until people migrate, and every feature reads both.
- `alert_severity` is written once per block instead of once per rule. That is the point: platforms can disagree on purpose.
- A search sits deeper than on 1.x, and placeholders add a small syntax to query text. In return each search answers a stated question and can be run safely.
- A rule no longer has a place for containment. Teams that kept it there move it to a playbook.
- `analysis` and its searches are specified before any implementation has run them. The rule that a revision can be amended until its registration is what allows a correction.

## Alternatives

- **Rename `configurations` only.** Rules stay the odd object, and severity, status and searches stay where they are.
- **Move the 1.x fields under `rule` with their names, as the issue first sketched.** It breaks every file and fixes only the indentation. The severity, techniques and response faults would need another break.
- **Platform keys directly on `rule`** (revisions 2 to 4). It mixes a closed set of fields with an open set of platforms, so a plugin's platform could shadow a field.
- **A wrapper for the payload inside each block** (`rule.detection.sentinel.payload`). It rules out every name collision, at the price of one more level in each block of each file. Reserving a few names does the same.
- **One severity for the rule that blocks override.** Two sources of truth again.
- **Only the vendors' own severity fields.** Splunk, Carbon Black Cloud and HarfangLab would need new payload fields, and sharing an inverse mapping from fourteen scales.
- **Separate `objective` and `signals` fields.** It cannot link a rule to signals of several objectives.
- **A response by stage: triage, investigation, containment, remediation** (revisions 4 and 5). It turned the rule into an incident-response playbook. Those stages depend on the asset and the organisation, not on the rule that fired.
- **`false_positives` and `blind_spots` as strings.** Triage, tuning and coverage could not use them.
- **Wait for RFC 0039 and accept both at once.** The two meet in one group of three keys. Waiting would hold back the reader, the model and the migration, which do not depend on it.

## Unresolved questions

None blocks the spec. One needs a live tenant: the form in which Splunk's drilldown takes the value of a `$field$` token as one safe literal. Until it is verified, the export of searches to Splunk drilldowns stays optional.

## References

- [opentidehq/specifications#24](https://github.com/opentidehq/specifications/issues/24)
- [specs/versioning.md](../specs/versioning.md)
- [RFC 0008](0008-rule-reviewed-date.md), [RFC 0010](0010-deployment-external-ids.md), [RFC 0011](0011-signal-reuse.md), [RFC 0021](0021-defender-graph-beta-detection-rules.md)
- [Splunk Enterprise Security: drilldown searches](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.6/investigations/investigate-findings-using-drilldown-searches-and-dashboards-in-splunk-enterprise-security)
- [Elastic Security: write investigation guides](https://www.elastic.co/docs/solutions/security/detect-and-alert/write-investigation-guides)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [RE&CT](https://github.com/atc-project/atc-react)
- An earlier implementation plan, against thirteen platforms and revision 6: `docs/internal/rule-2.0.md` on an unmerged branch of opentide
