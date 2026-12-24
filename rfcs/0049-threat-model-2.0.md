# RFC 0049: Threat model 2.0

- **RFC:** 0049
- **Title:** Threat model 2.0: procedures, relations to anything with an id, and a STIX 2.1 export
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Extends:** question 2, opens `threat::2.0`
- **Spec:** on acceptance: `specs/objects/threat-2.0.md` (new), `specs/sharing/stix-1.0.md` (new), and the files of [section 11](#11-affected-files-on-acceptance)
- **Issue:** [specifications#337](https://github.com/opentidehq/specifications/issues/337)
- **Builds on:** [RFC 0012](0012-rule-document-shape.md) (`rule::2.0`), [RFC 0003](0003-per-key-vocabulary-versioning.md) (vocabulary revisions)
- **Accepted together with:** the fields of [RFC 0046](0046-rule-unit-tests.md), [RFC 0050](0050-objective-model-2.0.md), [RFC 0051](0051-visibility-2.0.md) and [RFC 0052](0052-threat-simulation.md), registered in one release. What opentide does with the fields ships later, under each RFC
- **Related:** [RFC 0048](0048-linting.md) (linting: levels and groups) and [RFC 0040](0040-query-contracts.md) (query contracts)

## Summary

`threat::2.0` changes three things.

- **Procedures.** A threat lists the concrete ways attackers carry it out. Each has a UUID, its steps, and
  the traces each step leaves. An objective can say which of them it detects, a simulation can run one, and
  a group can be shown to use one.
- **Relations.** One list of links replaces `chaining`, `actors` and `cve`. A link can point to any
  opentide object, or to an entry of a public catalogue: an ATT&CK group, a program in LOLBAS, a malicious
  package in OSV, a CVE. It can carry a source, a confidence and dates.
- **STIX.** `opentide share export` writes the whole workspace as one STIX 2.1 bundle, up to a TLP level.

`threat::1.0` and `threat::1.1` stay valid. `opentide migrate` moves a workspace when asked, and keeps every
UUID.

## Motivation

The public library's 246 threats hold more than the model can express.

- **One technique, many files.** Fifteen threats carry T1053.005, Scheduled Task. Nine are ways to do it on
  Windows, three say what the task is for, and three are about Azure. A rule for one of the nine says
  nothing about the other eight, but by technique all of them look covered. Of the 53 public Sigma rules
  with that tag, matching by technique claims 477 pairs of rule and procedure. By our reading 88 are right.
- **Links point the wrong way.** By our reading about 75 of 84 `enabled` and `enabling` links are backwards,
  and 11 of 63 that say one threat comes before another. 132 threats have no link at all.
- **Names come without sources.** None of the 928 actor entries has a reference. In 339 of them the same
  group is already on that threat, once from ATT&CK and once from MISP.
- **The rest is prose.** CVE numbers stand in the text of 13 threats and in the `cve` field of none. The
  text of 67 threats names software that ATT&CK has an id for, and 39 name a Windows program that LOLBAS
  lists.
- **It reaches one platform.** `opentide share` puts the YAML file into a MISP event. No other CTI platform
  can read a threat.

## Detailed design

### 1. The document

A `threat::2.0` file has the root of `rule::2.0`: `name`, `metadata`, `references` and one block, `threat`.
`criticality` is gone from the root. This example has two of the nine procedures of a real threat:

```yaml
name: Windows scheduled task abuse
references:
  public:
    1: https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/
    3: https://attack.mitre.org/campaigns/C0024
metadata:
  uuid: 707bf160-5d78-42cc-85d3-e4831f62357c
  schema: threat::2.0
  version: 5
  created: "2022-12-14"
  modified: "2026-12-23"
  tlp: clear
threat:
  kind: technique
  description: |
    A scheduled task runs the attacker's command at a set time or event, under the
    account they choose.
  prerequisites: Control of a Windows endpoint, with the right to create tasks.
  surface: [OS::Windows]
  killchain: [Persistence]
  mitre_attack: [T1053.005]
  assessment:
    severity: Moderate incident
    viability: Likely
  procedures:
    - name: Create a task on a remote host
      uuid: d11bfb38-3a0c-4e38-a973-efa2da1e8a73
      killchain: [Lateral Movement]
      steps:
        - action: Runs schtasks.exe with /create and /s on the source host
          command: schtasks /create /s {{target.host}} /sc daily /tn "{{run}}" /tr calc.exe /st 09:00
          traces:
            - log: Windows Security::4688::CommandLine
              detail: schtasks.exe /create /s, on the source host
        - action: The target's service registers the task
          machine: target
          traces:
            - log: Windows Security::4698
      cleanup: schtasks /delete /s {{target.host}} /tn "{{run}}" /f
      relations:
        - relation: uses
          target: lolbas::Schtasks.exe
        - relation: used-by
          target: att&ck::C0024
          description: APT29 used schtasks to create tasks on remote hosts.
          evidence: [3]
    - name: Hide a task by deleting its security descriptor
      uuid: e2b93649-44d7-4007-9592-3baf79cd2b33
      killchain: [Defense Evasion]
      steps:
        - action: As SYSTEM, deletes the SD value of the task
          traces:
            - log: Sysmon::12
              detail: SD value deleted under Schedule\TaskCache\Tree\TASK
      relations:
        - relation: used-by
          target: att&ck::G0125
          confidence: High
          evidence: [1]
          first_seen: "2021-08"
          last_seen: "2022-02"
```

| Field of `threat` | Type | Required | Description |
|-------------------|------|----------|-------------|
| `kind` | `technique` \| `malware` \| `tool` \| `campaign` | yes | What the file describes. |
| `description` | string | yes | What the attacker does and why. |
| `aliases` | list[string] | no | Other names. For malware, tools and campaigns. |
| `types` | list[string] | no | What sort of malware or tool, in STIX's open vocabularies (`malware-type-ov`, `tool-type-ov`). |
| `first_seen`, `last_seen` | date | no | `YYYY`, `YYYY-MM` or `YYYY-MM-DD`. For malware, tools and campaigns. |
| `prerequisites` | string | no | What the attacker needs first. It was `terrain`. |
| `surface` | list[`surface::1.0`] | no | Unchanged. |
| `killchain` | list[`killchain::1.0`] | no | Always a list. |
| `mitre_attack` | list[`att&ck::1.2`] | [section 2](#2-techniques) | Technique ids. |
| `assessment` | object | yes | What your organisation thinks of it: `severity` (required), `viability`, `impact`, `leverage`, each with its 1.x vocabulary. |
| `procedures` | list[procedure] | no | [Section 3](#3-procedures). |
| `relations` | list[relation] | no | [Section 4](#4-relations). |

- Every other key, at any depth, MUST be an error. A `threat::1.x` key (`criticality`, `terrain`, `actors`,
  `chaining`, `cve`, and `severity`, `viability`, `impact`, `leverage` outside `assessment`) MUST be
  reported as `threat_legacy_key`, and the message MUST name its new place.
- A list that is present MUST NOT be empty.
- `last_seen` MUST NOT end before `first_seen` starts (`dates_reversed`). `2022-02` in both is one month.
- A threat of kind `technique` SHOULD be one goal on one platform. A different platform or goal is a threat
  of its own, and named software or a named campaign is a threat of that kind.

### 2. Techniques

Three questions about techniques have three answers. All readers MUST use these functions.

| Function | Answer | Used for |
|----------|--------|----------|
| `claims(procedure)` | Its own `mitre_attack`, or its threat's when it has none | coverage (RFC 0050) |
| `claims(threat)` | Its own `mitre_attack`, and nothing of its procedures | coverage (RFC 0050) |
| `techniques(threat)` | `claims` of the threat and of each of its procedures. For malware, a tool or a campaign, also `claims` of every threat and procedure it `uses`, one step far | search, filters, the ATT&CK matrix |

- Every procedure MUST claim at least one technique.
- A threat of kind `technique` MUST have `mitre_attack` or `procedures`.
- A threat of another kind MUST have at least one of `mitre_attack`, `procedures`, or a `uses` relation
  written from either end. Four of the five campaigns written for this RFC from real reports have neither
  list: everything they do is a procedure of another threat.
- `techniques` MUST NOT be used to say that something is detected, or to build something that is shared. It
  reads other files, which have a TLP of their own.

### 3. Procedures

A procedure is one way to do what the threat describes.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | What the attacker does, in a few words. Unique in the file. |
| `uuid` | UUIDv4 | yes | The id that others point to. Unique among all objects, procedures, objectives' entries and signals of the workspace (`duplicate_id`). |
| `description`, `prerequisites` | string | no | Where the name and the steps do not say enough. |
| `mitre_attack`, `surface`, `killchain` | list | no | Only where they differ from the threat's. The procedure's list replaces the threat's; the two MUST NOT be merged. |
| `steps` | list[step] | no | What happens, in order. |
| `relations` | list[relation] | no | [Section 4](#4-relations). |
| `setup`, `cleanup`, `shell` | | no | What a test machine does around the steps' commands. RFC 0052 defines them. |

| Field of a step | Type | Required | Description |
|-----------------|------|----------|-------------|
| `action` | string | yes | What happens. What the attacker really typed belongs here or in the description. |
| `command` | string, or map[surface, string] | no | A harmless form that a test machine can run. RFC 0052 defines how. |
| `machine` | string | no | The other machine that the step runs on (RFC 0052). Not `on`, which a YAML 1.1 reader takes for the boolean true. |
| `traces` | list[trace] | no | What the step leaves behind. |

A trace has `log`, `detail`, or both. `log` is the name of a log in the vendor's words, such as
`Windows Security::4698` or `Sysmon::13::TargetObject`. RFC 0051 defines these names and which of your
datasets hold them. `detail` is text: what to look for there.

- A procedure has no status, severity or TLP of its own. It has its file's. A procedure that needs a
  stricter TLP goes into its own threat, linked with `variant-of`.
- In malware and in a campaign, procedures SHOULD be written in the order in which they usually first
  happen, and [the loop check](#5-checks) reads that order.
- A threat that becomes a procedure of another keeps its UUID and its techniques
  ([section 8](#8-migration)). A reference to it then resolves to the procedure. The 1.x fields that name a
  threat, `objective.threats` and `chaining[].vector`, accept a procedure's UUID too and read it as
  `claims(procedure)`, so folding breaks no file that has not migrated.
- Another threat that does the same thing links to the procedure. It does not describe it again.

### 4. Relations

```yaml
relations:
  - relation: used-by            # required
    target: att&ck::G0125        # required: a UUID of the workspace, or <catalogue>::<id>
    description: HAFNIUM hid the tasks that Tarrask created.
    confidence: High             # Low | Medium | High
    evidence: [1]                # keys of this file's references
    first_seen: "2021-08"
    last_seen: "2022-02"
```

It reads as a sentence: this object, the relation, the target. `relations` is a field of a threat, of a
procedure and, as RFC 0050 defines it, of an objective and an approach.

#### 4.1 The names

The list is closed. Each name has an opposite, and each says what may stand at either end.

| Relation | Opposite | From | To | Needs evidence |
|----------|----------|------|----|:-:|
| `uses` | `used-by` | group, campaign, malware, tool, technique, procedure | technique, procedure, malware, tool, program, package | yes, except to a program or package |
| `attributed-to` | `responsible-for` | malware, tool, campaign | group, campaign | yes |
| `exploits` | `exploited-by` | any threat, procedure | vulnerability | yes |
| `delivers` | `delivered-by` | any threat, procedure | malware, tool | yes |
| `targets` | `targeted-by` | any threat, procedure | sector, country | yes |
| `precedes` | `follows` | any threat, procedure | any threat, procedure | |
| `enables` | `enabled-by` | any threat, procedure | any threat, procedure | |
| `variant-of` | `has-variant` | any threat, procedure | the same kind; a technique and a procedure count as one kind | |
| `mitigates` | `mitigated-by` | mitigation, countermeasure | any threat, procedure | |
| `tests` | `tested-by` | test | any threat, procedure | |
| `derived-from` | `source-of` | anything | anything | |
| `same-as` | `same-as` | malware, tool, campaign | the same kind | |
| `complements` | `complements` | objective | objective | |
| `related-to` | `related-to` | anything | anything; `description` is required | |

- A technique or a procedure does not `use` another technique or procedure. `precedes`, `enables` or
  `variant-of` says how they relate.
- A link between a threat and its own procedure MUST be refused: the file already says it.
- An entry of a catalogue stands where its kind may stand: `att&ck::S0154` is a threat of kind `malware`.
- A relation MAY be written from either end, once. opentide MUST show it on both objects, with the name
  that fits each.
- `enables`: the first makes the second possible or easier. The opposite is spelled `enabled-by`, so that
  the sentence cannot be read both ways, as `enabled` could.
- Four links stay fields, because coverage is computed from them: `mitre_attack`, `objective.threats`, an
  approach's `detects`, and a rule's `implements`. They MUST NOT be written as relations.

#### 4.2 The catalogues

A target that is not a UUID is `<catalogue>::<id>`. A relation asks for a kind of thing, never for a
catalogue, so a new catalogue needs no new relation and no new schema revision.

| Kind | Catalogues, best first | Example |
|------|------------------------|---------|
| group | `att&ck`, `misp` | `att&ck::G0125` |
| malware, tool, campaign | `att&ck`, `malpedia` (malware) | `att&ck::S1011` |
| program | `lolbas`, `gtfobins`, `loobins` (macOS), `lolesxi`, `hijacklibs` (planted DLLs), `loldrivers`, `lolrmm` (remote access tools), `lottunnels` | `lolbas::Certutil.exe` |
| package | `osv`, ids that start with `MAL-` | `osv::MAL-2026-2307` |
| vulnerability | `cve`, `osv` (other ids) | `cve::CVE-2025-53770` |
| test | `atomic`, `stratus`, `caldera` | `atomic::2e5eac3e-327b-4a88-a0c0-c4057039a8dd` |
| mitigation, countermeasure | `att&ck`, `d3fend` | `att&ck::M1026` |
| detection | `sigma`, `att&ck` (detection strategies) | `sigma::<rule UUID>` |
| sector | `sector`, the names of the `sectors` vocabulary | `sector::Defense` |
| country | `country`, ISO 3166-1 alpha-2 | `country::VN` |

- Each thing SHOULD be named by the first catalogue that has it. One name for one thing keeps its links
  together.
- **Kind of an entry.** It is its catalogue's kind. In `att&ck` the id says it: `G` is a group, `C` a
  campaign, `M` a mitigation, `DET` a detection, and `S` malware or a tool, whichever the shipped entry is.
  An entry whose kind is not known may be any kind of its catalogue, and `relation_ends` is reported only
  when none of them is allowed. A technique id is not a target; the message names `mitre_attack`.
- **Spelling.** Catalogues and ids are compared without regard to ASCII case, as UUIDs are. The editor
  suggests the catalogue's spelling.
- **What opentide ships.** Each entry's id, name and address, and nothing else. Some catalogues are under
  the GPL, and their commands and rules change often. The 12 lists tried for this RFC hold 10,613 entries in
  307 kB compressed. The editor in a browser MUST load them on demand.
- **ATT&CK is the exception.** The [STIX export](#7-the-stix-export) needs MITRE's own objects, techniques
  included, so the command line also holds those: 2,536 objects, 1.5 MB compressed. The editor does not.
- **An id that a shipped catalogue does not have** never blocks, because the catalogue may be newer than the
  release. Where opentide ships no list, as for `cve` and `osv`, it checks the form of the id only.
- An organisation adds a catalogue of its own, such as its approved remote access tools, as every
  vocabulary is extended:

```toml
# .opentide/configurations/schema.toml
[[vocabulary.catalogues]]
id = "our-tools"
name = "Approved remote access tools"
kind = "program"
address = "https://cmdb.example.org/tools/{id}"
```

`kind` is one of the words in the first column of the table. An `id` that a shipped catalogue has is a
configuration error. Such a catalogue is private: its entries [never leave with an
export](#72-rules).

### 5. Checks

`opentide validate` and the editor report these. All of them read the full index, in every scope. The commit
hook and the pipelines that opentide generates run `validate --strict`, where a warning fails, so a finding
that must not block is not a warning here.

| Code | Level | When |
|------|-------|------|
| `threat_legacy_key` | error | A `threat::1.x` key |
| `threat_technique_missing` | error | [Section 2](#2-techniques)'s rule for a technique, for another kind, or for a procedure (at `procedures[i]`) is broken |
| `dates_reversed` | error | `last_seen` ends before `first_seen` starts, on a threat or a relation |
| `invalid_ref` | error | A target UUID that nothing in the workspace has |
| `relation_catalogue_unknown` | error | A catalogue that neither opentide nor `schema.toml` declares |
| `relation_ends` | error | The relation does not allow these two kinds, the link is between a threat and its own procedure, or the target is a technique id |
| `relation_to_itself` | error | Both ends are the same object |
| `relation_duplicate` | error | The same link a second time, from either end. The message names the first |
| `relation_loop` | error | A loop in `precedes`, in `variant-of` or in `derived-from`. For `precedes`, the order of the procedures of malware and of a campaign counts as links. The message lists the loop |
| `relation_evidence_unknown` | error | A key in `evidence` that the file's `references` do not have |
| `relation_description_missing` | error | `related-to` without `description` |
| `procedure_name_duplicate` | error | Two procedures of a file have the same `name` |
| `trace_log_unknown` | info | No known list of logs has this `log`. RFC 0051 defines what that means |

**Files of 1.x stay as valid as they are.** Their links are read, so that the graph is whole, but only an
entry of a 2.0 file gets a code of this section or of the lints below. `invalid_ref` stays as it is today. A
2.0 entry that repeats a link of a 1.x file, and a loop that closes only through one, are `info`. The library
has six links that two 1.x files write at each other. They are correct today and stay so.

`opentide lint` gets a check `relations`. Its codes are in the group `hygiene` and have the level `advisory`,
which [RFC 0048](0048-linting.md) defines: shown, and never a failure, `--strict` included. A team can raise
them to an error in `lint.toml`.

| Code | When |
|------|------|
| `relation_evidence_missing` | A relation that needs evidence has none |
| `relation_entry_unknown` | The catalogue has no such entry |
| `relation_suggested` | A step's command runs a program that a catalogue lists, and no relation names it |

RFC 0048's `technique_removed` MUST read the procedures of a threat too. In the library, 15 of 246 threats use
a technique id that ATT&CK 20.1 has revoked or deprecated.

The library has 121 distinct `precedes` links after migration and no loop in them, so the loop check breaks
nothing there. `enables` may form a loop. The library has one, two Azure threats that help each other.

### 6. Reading more than one revision

One reader answers for the family ([versioning](../specs/versioning.md#version-neutral-readers)):

| Question | `threat::1.0`, `threat::1.1` | `threat::2.0` |
|----------|------------------------------|---------------|
| Its kind | `technique` | `threat.kind` |
| What it claims | `threat.mitre_attack` | [section 2](#2-techniques) |
| Its procedures | none | `threat.procedures` |
| Its links | `chaining`, `actors` and `cve`, read as relations by the table of [section 8](#8-migration) | `relations`, of the threat and its procedures |
| Its severity | `threat.severity` | `threat.assessment.severity` |
| Its criticality | `criticality` | none |
| What the attacker needs | `threat.terrain` | `threat.prerequisites` |
| Its stages | `threat.killchain`, as a list | `threat.killchain` |

`threat::1.x` is superseded, not deprecated. Threats of both revisions MAY be in one workspace, in one
objective and at the two ends of one link.

### 7. The STIX export

`opentide share export --max-tlp <level>` writes one STIX 2.1 bundle of the workspace to standard output, or
to `--output <file>`. `--max-tlp` is required, as `max_tlp` is in a sharing block. It reads no
`sharing.toml`, sends nothing and writes no ledger. It has no scope filter, because a part of a graph loses
its links. Files of every registered revision are exported, each read through its family's one reader: a
signal of `objective::1.1` is an approach.

#### 7.1 The mapping

| opentide | STIX 2.1 |
|----------|----------|
| Threat | `attack-pattern`, `malware` (`is_family` is `true`), `tool` or `campaign`, by `kind`, with the threat's UUID |
| Procedure | `attack-pattern` with the procedure's UUID. The threat `uses` it |
| Steps | One `attack-flow` for each procedure with steps, and one `attack-action` for each step ([Attack Flow 2.0.0](https://center-for-threat-informed-defense.github.io/attack-flow/)). `scope` is `malware`, `campaign` or, for other kinds, `other`. `start_refs` names the first action, and `effect_refs` of each action the next |
| `mitre_attack` | `uses` to MITRE's own object |
| `killchain`, `surface` | `kill_chain_phases` (`unified-kill-chain`), `x_mitre_platforms` where ATT&CK has the platform |
| Objective, approach | `x-mitre-detection-strategy`, `x-mitre-analytic`. The strategy names its approaches in `x_mitre_analytic_refs`, a reused one by its own id |
| What an approach detects | `detects`, from the analytic and from its strategy, to the threat or procedure. A threat of the scope that no approach detects gets `related-to` from the strategy |
| Rule | One `indicator` for each platform block that has a query and is in production. It `implements` its approaches and `indicates` what they detect. `pattern` is the query as the block writes it, without exclusions, `pattern_type` is opentide's name of the language, and `valid_from` is `created` |
| `metadata.tlp`, `pap`, `organisation` | OASIS's TLP 2.0 marking, a label such as `PAP:RED`, `created_by_ref` |
| `references.public` | `external_references` |

| Relation | `relationship_type` |
|----------|---------------------|
| `uses`, `delivers`, `targets`, `mitigates`, `derived-from`, `related-to` | the same name, which STIX defines |
| `attributed-to` | `authored-by` from malware to a group, else the same name |
| `exploits` | `exploits` from malware, `targets` from anything else, as STIX defines them |
| `same-as` | `duplicate-of` |
| `complements` | `related-to` |
| `precedes`, `enables`, `variant-of` | the same name. STIX allows names of one's own |
| `tests`, and `derived-from` to a detection | an entry of `external_references`. STIX has no object for a test or a public rule |

`description` is `description`, `confidence` is 15, 50 or 85 (the middle of STIX's Low, Medium and High), and
`evidence` is `external_references`. `first_seen` and `last_seen` are `start_time` and `stop_time`: a partial
date starts at its first instant and ends at its last millisecond, in UTC. The relationship always goes from
the relation's *From* to its *To*; the extension keeps the name the author wrote.

| Target | STIX object |
|--------|-------------|
| `att&ck`, and each technique | MITRE's own object, unchanged, with MITRE's identity and its marking, which holds the copyright notice |
| group known only to `misp` | `intrusion-set`, with MISP's UUID |
| program | `tool` |
| package `MAL-`, malware of `malpedia` | `malware` |
| vulnerability, sector, country | `vulnerability`, `identity` of class `class` with the sector's STIX name, `location` |
| countermeasure | `course-of-action` |

MITRE's objects travel with the bundle because receivers drop links to what they do not have. Without them,
1,231 of the library's 1,723 relationships point at something outside the bundle, and misp-stix reads 13
groups in place of 97. An `att&ck` or `misp` entry that this release does not know has no object, so its
links are left out and counted.

What STIX has no property for goes into one extension,
`extension-definition--0d1cbb0e-7a0f-4f0e-8a51-1f3f7a2f9a10` (`property-extension`), whose JSON Schema is
published at `schemas/stix/opentide-extension-1.0.json`. A tool that ignores it still reads everything else.
Its keys hold the fields as the file writes them:

| On | Keys |
|----|------|
| Threat, strategy, indicator | `schema`, `version`, `created`, `modified`, `pap` |
| Threat | `kind`, `assessment`, `prerequisites`, `surface`, `killchain`, `mitre_attack`, `first_seen`, `last_seen`, `procedures` |
| Procedure | `procedure_of`, `flow_ref`, `prerequisites`, `surface`, `killchain`, `mitre_attack`, `shell` |
| Step | `command`, `traces`. A STIX key takes no `::`, so a `command` by surface is a list of `surface` and `command` |
| Strategy | `description`, `priority`, `type`, `threats` |
| Analytic | `signal`, `data`, `correlates`, `detectors`, `fidelity`, `methodology` |
| Indicator | `rule`, `platform`, `status`, `alert_severity` |
| Relationship | `relation`, `written_as`, `target`, `first_seen`, `last_seen` |

A list of UUIDs in it (`procedures`, `threats`, `correlates.approaches`) holds only those that are in the
bundle.

#### 7.2 Rules

- **Ids are stable.** An object with a UUID keeps it, in lower case. Every other id is a UUIDv5 in the
  namespace `5b0e6f0c-6f1a-4a54-9d0c-2f6f0e3a7c11`, over the name built from these parts. In a part, `\` and
  `|` get a leading `\`, and the parts are joined with `|`.

| Object | Parts |
|--------|-------|
| `relationship` | `relationship`, the id of its source, the relation's name on the *From* side, the id of its target. For links that are fields the name is `technique`, `procedure`, `scope`, `detects`, `implements` or `indicates` |
| `indicator` | `indicator`, the rule's UUID, the platform |
| `attack-flow` | `attack-flow`, the procedure's UUID |
| `attack-action` | `attack-action`, the procedure's UUID, the step's position from 1 |
| Object for a catalogue entry | `entry`, the STIX type, the catalogue, the entry's id in ASCII lower case |
| Author of the extension | `author`, `opentide` |
| `bundle` | `bundle`, then the `id` and `modified` of each object in order |

- **Bytes are stable.** Two exports of the same files MUST be byte for byte equal. Objects are sorted by `id`,
  and the bundle is written as canonical JSON ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)).
- **Dates come from the files.** `created` is `metadata.created` at midnight UTC. `modified` is
  `metadata.modified` at midnight plus the version as milliseconds: `n` for an integer, `a × 1,000,000 + b ×
  1,000 + c` for `a.b.c`, never before `created`. A second version on the same day is then newer. A version
  that is neither, that does not fit in the day, or whose `b` or `c` is over 999 is refused
  (`share_version_unusable`). A relationship has the dates of the file that wrote it. An object for a
  catalogue entry or an organisation has `2026-01-01T00:00:00.000Z`.
- **Everything carries its file's marking.** Each object and each relationship that comes from a file has
  that file's TLP marking, and its `created_by_ref` when the file names an organisation. An organisation is an
  `identity` with `metadata.organisation.uuid`; when files of the
  bundle give it two names, the first in path order wins.
- **Definitions are in the bundle:** the TLP markings and extension definitions it uses, with their authors.
- **No ATT&CK id on a threat.** An `external_references` entry of `mitre-attack` MUST NOT be written on an
  opentide object. OpenCTI treats two attack patterns with one ATT&CK id as the same, and would put our text
  on MITRE's technique.
- **What stays home.** `metadata.author` and `contributors`, `references.internal` and `reports`, evidence
  that points to them, everything of a rule that 7.1 does not name, [what no form of sharing
  carries](#74-what-no-form-of-sharing-carries), and each relation to an entry of a catalogue that
  `schema.toml` declares, or that it adds to one of opentide's.
- **What is above the level stays home without a trace.** An object whose TLP is above `--max-tlp`, missing
  or unknown MUST NOT be in the bundle, and neither may any link, list entry or id that names it. An object
  for a catalogue entry, a technique or an organisation is there only when something in the bundle names it:
  a CVE that only a withheld threat names would give that threat away.
  [Section 9](#9-what-is-proved) proves it.
- **Text is checked, not changed.** When any text that would be exported, a query or a public reference
  included, contains the UUID of a withheld file, or of a procedure or an approach in one, in any case, the
  export fails with `share_text_names_withheld`, which names the file and the field. Names are not checked,
  because a name can be an ordinary word.
- **It says what it left out.** The command MUST print on standard error how many objects and links it left
  out, and for which reason. That goes to the person who runs it, never into the bundle.
- **It writes all or nothing.** The export runs the checks that a share runs first. An error of theirs or
  one of the two codes above writes nothing, creates no file and exits 1. A missing or unknown `--max-tlp`
  exits 2. A workspace with nothing to export gives a valid bundle without its objects, and exits 0.

#### 7.3 OpenCTI

OpenCTI refuses relationships its own model does not have, such as an attack pattern that `uses` another.
`--form opencti` writes the same bundle with these changes: a procedure is `subtechnique-of` its threat,
the other way round; any other link that OpenCTI has no name for becomes `related-to`, with the real name in
brackets at the start of its description. OpenCTI has no type for detection strategies, analytics and attack
flows, so they are left out with their links, and an indicator `indicates` the threats directly. The list of
links it allows is taken from its source, by version.

#### 7.4 What no form of sharing carries

Nothing that is shared, by STIX, by MISP or as YAML, holds what opentide itself runs: `setup` and `cleanup` of
a procedure, `machine` of a step, and `tests` of a rule. A procedure without `cleanup` never runs
([RFC 0052](0052-threat-simulation.md)), so a threat that somebody imports cannot start anything until they
have written one. `command` stays, as text.

This joins the rule on exclusions in [sharing](../specs/sharing.md#requirements), and says how a key leaves a
YAML file:

- The document that is sent is the file's own bytes without the lines of the removed keys. Comments, order and
  indentation of all other lines stay. A comment inside a removed key goes with it. A removed key that opens a
  list item hands its dash to the next key.
- opentide MUST read the result back and compare it with the file, less those keys. When they differ, as they
  can in YAML's flow style, the object is `failed` (`share_key_not_removable`) and nothing is sent.
- The content hash is over the document that is sent. A change in `cleanup` alone then sends nothing.

MISP keeps its form otherwise. The event of a `threat::2.0` is built from that file alone, because another
file has a TLP of its own and the content hash does not cover it:

- The threat level comes from `assessment.severity`, the technique tags from `claims` of the threat and of
  each of its procedures, and the threat actors from the groups in `used-by` and `attributed-to`, on both.
- An entry of `objective.threats` that is a procedure gives an `opentide-relation` to the threat that holds
  it, because only files have events. An approach bound with `reuse` already gives its owner's.
- When a threat that was shared has become a procedure, `share push` says so (`folded_into`) and prints the
  `share retract --uuid` command for its old event. It retracts nothing by itself.

#### 7.5 What was tried

A script converted the library, exported it with its objectives and rules, and read it back.

| Question | Result |
|----------|--------|
| Is it valid? | 2,513 objects, 3.6 MB. The OASIS validator finds no error, and all 21 attack flows fit their schema |
| Is anything lost? | 232 of 232 threats read back equal, apart from what stays home, and so do 19 threats written from five real reports |
| Is it stable? | Two exports are identical |
| Does anything leave above the level? | In 120 exports with random TLP levels, no bundle held any of 22,138 withheld ids, or any of 19,898 entries that only withheld files name |
| OpenCTI | Its source allows 796 of 1,639 links as they are, and all of them in the OpenCTI form |
| MISP | misp-stix reads all 253 threats and procedures as galaxy clusters. It skips strategies, analytics and flows |

No bundle has been imported into a running OpenCTI or MISP. A second script took the keys of section 7.4 out of
23 threats in YAML. Each reads back equal to its original without them, and two in flow style were refused.

### 8. Migration

One `opentide migrate` rewrites the visibility files, then threats, objectives and rules, and writes all files
or none ([RFC 0050](0050-objective-model-2.0.md#12-migration)). It follows
[versioning](../specs/versioning.md): it is asked for, goes forward only, and does not change
`metadata.version`. Its part for threats:

| `threat::1.x` | `threat::2.0` |
|---------------|---------------|
| — | `kind: technique` |
| `criticality` | Dropped, and listed in the report |
| `threat.terrain` | `prerequisites` |
| `severity`, `viability`, `impact`, `leverage` | Moved into `assessment` |
| `killchain` | A list |
| `cve[]`, which opentide reads although the 1.x specs do not list it | `exploits`, `cve::<id>` |
| `actors[]` | `used-by`, with `sighting` in the description. The same group from ATT&CK and MISP becomes one link, to ATT&CK, with both texts |
| `actors[].references` | Added to `references.public` when missing, and named in `evidence` |
| `chaining`: `precedes`, in either spelling | `precedes` |
| `chaining`: `succeeds` | `follows` |
| `chaining`: `implements`, `implemented` | `variant-of`, `has-variant`. Listed for review |
| `chaining`: `synergize` | `related-to`. Without a description it gets "The two support each other." |
| `chaining`: `enabled`, `enabling` | `enabled-by`, `enables`. Listed for review |

- `implements`, `implemented`, `enabled` and `enabling` are read as authors used them, which is the opposite
  of what the `chaining_relations` vocabulary says. It defines `enabled` as "allowed by this TVM", yet about
  75 of the library's 84 `enabled` and `enabling` links only make sense the other way round, and so do its
  `implements` links. The reader of [section 6](#6-reading-more-than-one-revision) does the same.
- A MISP group is the ATT&CK group that has its name in the `actors` vocabulary or, when none has, the one
  that has one of its aliases, without regard to case. It has to be exactly one; else the link stays with MISP.
- A link that another file already has MUST NOT be written again. The files are read in path order. The
  description of the second goes to the report, with the file and the entry that hold the link.
- The report MUST list what a reader has to decide: every link that the table lists for review, every
  relation without evidence, and the CVEs, software and programs that the text names and no relation does.
- The command invents no procedures, steps or kinds. A second pass does, by an agent with a person's
  review. Threats that are ways to do the same thing become procedures of one file, with their UUIDs.
- Folding by itself MUST NOT change what a UUID claims. A threat whose `mitre_attack` differs from the new
  threat's keeps it as the procedure's own list. Without one the procedure takes the new threat's list, and
  a rule that detects it could be credited with more. A threat that has no list to keep is listed for
  review. Correcting a list is a change of its own. Of the 12 library threats folded for this RFC, nine
  keep their list, and we corrected three by hand, each of which named a technique next to its own
  sub-technique.

All 246 library threats convert, and every result fits the schema.

### 9. What is proved

Four functions decide things that fail without a sign, over inputs no test can cover. They MUST be proved
with Verus in the pull request that adds them. All four contracts were tried: a model of the functions
verifies, and Verus refused each of 18 versions with a planted mistake. The model is in the
[pull request](https://github.com/opentidehq/specifications/pull/341) of this RFC. It is not opentide's code, which has to be proved when it is written.
Casts and triggers are left out here.

**1. A link is stored once, whichever end wrote it, and no entry is dropped without being reported.**
`opentide_workspace::relations::links`

```rust
pub struct Link { pub from: usize, pub relation: Relation, pub to: usize }  // positions in the index
pub struct Links { pub first: Vec<usize>, pub again: Vec<(usize, usize)> }  // kept; (repeat, first)

spec fn flipped(l: Link) -> Link { Link { from: l.to, relation: opposite(l.relation), to: l.from } }
spec fn same_link(a: Link, b: Link) -> bool { a == b || a == flipped(b) }

pub fn links(e: &[Link]) -> (r: Links)
    ensures
        r.first.len() + r.again.len() == e.len(),
        forall|a: int, b: int| 0 <= a < b < r.first.len()
            ==> r.first[a] < r.first[b] < e.len() && !same_link(e[r.first[a]], e[r.first[b]]),
        forall|k: int| 0 <= k < r.again.len()
            ==> r.again[k].1 < r.again[k].0 < e.len() && same_link(e[r.again[k].0], e[r.again[k].1]),
        forall|a: int, b: int| 0 <= a < b < r.again.len() ==> r.again[a].0 < r.again[b].0,
        forall|k: int| 0 <= k < r.again.len() ==> r.first@.contains(r.again[k].1),
        forall|i: int| 0 <= i < e.len()
            ==> exists|k: int| 0 <= k < r.first.len() && same_link(e[r.first[k]], e[i]);
```

The graph, the counts, `relation_duplicate` and the export all read this result. `opposite` is a match over
the closed list, and the proof needs `opposite(opposite(r)) == r` for each name. Every entry is either kept or
reported, never both and never twice, which is a lemma of the trial. Catalogue entries get their position
without regard to case, so two spellings of one id are one end.

**2. When `precedes` has no loop there is an order, and when it has one the loop is shown.**
`opentide_workspace::relations::order`

```rust
spec fn is_loop(e: Seq<(usize, usize)>, c: Seq<usize>) -> bool {
    &&& c.len() > 0
    &&& forall|k: int| 0 <= k < c.len() ==> c[k] < e.len()
    &&& forall|k: int| 0 <= k < c.len() - 1 ==> e[c[k]].1 == e[c[k + 1]].0
    &&& e[c.last()].1 == e[c[0]].0
}

pub fn order(n: usize, e: &[(usize, usize)]) -> (r: Result<Vec<usize>, Vec<usize>>)
    requires n < usize::MAX, forall|i: int| 0 <= i < e.len() ==> e[i].0 < n && e[i].1 < n,
    ensures match r {
        Ok(place) => place.len() == n
            && forall|i: int| 0 <= i < e.len() ==> place[e[i].0] < place[e[i].1],
        Err(c) => is_loop(e@, c@),
    };
```

It ends on every input. An order and a loop exclude each other, which is a lemma of the trial, so an error is
never a false alarm. Among nodes that are ready, the lowest position comes first, so the order is always the
same. The proof does not say how long it takes, and the trial's functions are slow on large graphs. The work of
`links`, `order` and `release` MUST grow about in line with the number of links, and a benchmark of 10,000 links
holds that. `variant-of` and `derived-from` use the same
function. The explorer and generated documents draw a campaign in this order.

**3. Nothing above the level leaves, and nothing in the bundle names or betrays it.**
`opentide_connectors::share::stix::release`

```rust
/// Object: of the workspace. A procedure and an approach have a place too, with their file's TLP.
/// Entry: something public outside it: of a catalogue that opentide ships, a technique, an organisation.
/// Private: of a catalogue that schema.toml declares. Unknown: an id that nothing has.
pub enum End { Object(usize), Entry(usize), Private, Unknown }
pub struct Released { objects: Vec<usize>, links: Vec<usize>, entries: Vec<usize> }

spec fn within(tlp: Option<Tlp>, max: Tlp) -> bool { tlp is Some && tlp->0 <= max }
spec fn may_leave(tlp: Seq<Option<Tlp>>, max: Tlp, x: End) -> bool {
    match x {
        End::Object(i) => i < tlp.len() && within(tlp[i], max),
        End::Entry(_) => true,
        End::Private | End::Unknown => false,
    }
}
spec fn kept(tlp: Seq<Option<Tlp>>, max: Tlp, l: (End, End)) -> bool {
    may_leave(tlp, max, l.0) && may_leave(tlp, max, l.1)
}
spec fn named(tlp: Seq<Option<Tlp>>, links: Seq<(End, End)>, max: Tlp, c: usize) -> bool {
    exists|j: int| 0 <= j < links.len() && kept(tlp, max, links[j])
        && (links[j].0 == End::Entry(c) || links[j].1 == End::Entry(c))
}

pub fn release(tlp: &[Option<Tlp>], links: &[(End, End)], entries: usize, max: Tlp) -> (r: Released)
    ensures
        forall|i: usize| r.objects@.contains(i) <==> i < tlp.len() && within(tlp[i], max),
        forall|j: usize| r.links@.contains(j) <==> j < links.len() && kept(tlp@, max, links[j]),
        forall|c: usize| r.entries@.contains(c) <==> c < entries && named(tlp@, links@, max, c),
        increasing(r.objects@), increasing(r.links@), increasing(r.entries@);
```

A TLP that is missing or not one of the five is `None` and never leaves. An entry that only withheld objects
name is not in `entries`. The proof covers what `release` is given, so three things around it matter:

- Every field that names something MUST reach `release` as a link. For UUIDs these are a relation's `target`,
  `objective.threats`, `detects`, `reuse`, `correlates.approaches`, `implements`, `covered_by`, the list of a
  threat's procedures, and in the 1.x revisions `chaining[].vector`, a signal's `reuse` and `parent`, and
  `detection_model`. For entries they are a relation's `target`, `mitre_attack`, `actors[].name`, `cve` and
  `metadata.organisation`. These fields carry a role in the schema, as techniques do today, and a test over
  the schema of every registered revision fails on a UUID field without one.
- The bundle writer MUST take a `Released`, whose fields are private, so only `release` can build one. Then no
  code path writes what was not released.
- An end-to-end test marks each fixture `red` in turn and looks in the bytes of the bundle for its UUID, for
  those of its procedures and approaches, and for a CVE, a group and a technique that no other fixture names.

**4. Different things never get their STIX id from the same name.**
`opentide_connectors::share::stix::name`

```rust
spec fn joined(parts: Seq<Seq<char>>) -> Seq<char>;  // the text section 7.2 describes

pub fn name(parts: &[&str]) -> (r: String)
    requires parts.len() > 0,
    ensures
        r@ == joined(views(parts)),
        forall|other: Seq<Seq<char>>| other.len() > 0 && joined(other) == r@ ==> other == views(parts);
```

Without the escaping, two links could get one id, and a receiver would keep only one of them. opentide has a
proof of the same shape, `theorem_join_injective` of `opentide_connectors::drift::path`. Like it, this
function MUST use the shared escape table, `opentide_core::escape`. The proof is about lists of parts. The table
of [section 7.2](#72-rules) gives different things different lists, and a unit test checks that no two of its
rows start with the same word.

**Not proved, and why.**

| Property | Held by |
|----------|---------|
| Reading a bundle back gives the same document | A property test over generated documents, and the library. The writer is serde over JSON, which Verus does not reach (rule 4 of the [Verus skill](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md)). The exporter takes a document apart field by field without `..`, so a new field that nobody exports or lists as staying home does not compile |
| A migration loses no text | A property test: every text of the 1.x file is in the 2.0 file or in the report |
| `claims` and `techniques` | Unit tests. The specification would repeat the code (rule 1) |
| Which kinds a relation joins | A test of each pair in the table (rule 3) |
| Everything from a file carries its marking | A test that nothing from an `amber` file lacks the amber marking, over every kind of object |
| Taking keys out of a YAML file | The command reads the result back and compares it, every time |

RFC 0050 holds the proof that a rule which lists approaches is credited only with what those approaches name, so
folding or merging files cannot raise its coverage. A rule that lists a whole objective gains what the
objective gains, and `rule_implements_whole` reports it. RFC 0052 holds the proof that commands without
`cleanup` never run.

### 10. Other surfaces

- The explorer and generated documents show procedures under their threat, and relations on both ends.
- `get_chaining` of the MCP server becomes `get_relations`, for any object, a procedure included.
  `get_chaining` stays for one minor release as an alias of it. The change of shape is in the release notes.
- MISP sharing changes as [section 7.4](#74-what-no-form-of-sharing-carries) says. Procedures are in the
  attached YAML.
- A deploy, a rule's fingerprint and drift do not read a threat, and do not change.

### 11. Affected files on acceptance

- `specs/objects/threat-2.0.md` (new): sections 1 to 6 and 8. `threat-1.0.md` and `threat-1.1.md`: a note
  that they are superseded. There and in `objective-1.0.md` and `objective-1.1.md`, a History row: a reference
  to a threat accepts a procedure's UUID.
- `specs/sharing/stix-1.0.md` (new): sections 7.1 to 7.3. `specs/sharing.md`: `export`, which needs no block,
  and section 7.4. `specs/sharing/misp-1.0.md`: section 7.4, where "verbatim" becomes "the file's own bytes
  without the keys that sharing removes", the tags and relations of the 2.0 objects, and `folded_into`.
- `specs/versioning.md`: the reader's table. `specs/metadata.md`: UUIDs of procedures.
  `specs/validation.md`: the codes of section 5.
- `specs/linting.md`: the check `relations`. `lints/catalogue.toml` and `lints/pages/`: its three codes.
- `schemas/pins/threat.toml`: `["threat::2.0"]`. `schemas/stix/opentide-extension-1.0.json` (new).
- `vocabularies/relations.vocab.toml` (new): the names, each with its opposite, its ends and whether it needs
  evidence. `vocabularies/catalogues.vocab.toml` (new): the catalogues, each with its kinds, the form of its
  ids and its address. `chaining_relations`, `criticality` and `actors` stay while 1.x pins them.
- `fixtures/valid/`: a technique with procedures, malware, a tool, a campaign without techniques of its own.
  `fixtures/invalid/`: one file for each error. `fixtures/cross-object/threat-relations/`: the checks that
  need two files. `fixtures/sharing/stix/`: a workspace with its bundle in both forms, and with one object
  above the level. `fixtures/migration/`: 1.1 to 2.0 with the report.
- opentide: the model, the reader and the checks first, then the migration, then the export, then the
  explorer and the MCP server.

The fields are registered in one release, together with those of RFCs 0046, 0050, 0051 and 0052. An approach's
`detects` needs procedures, and a procedure alone gives nobody coverage.

## Drawbacks

- Files get longer. A threat with nine procedures and their traces is several hundred lines.
- Writing procedures is work: someone has to read the sources of each threat once. An agent can draft it, and
  a person has to review it.
- Filters on `criticality` stop working on migrated threats.
- 602 relations of the library have no source, 589 of them to an actor. Each gets a lint finding until someone
  adds one.
- A threat whose `kind` changes gets a new STIX id, because the type is part of the id. A receiver then has
  both, and has to delete the old one.
- The catalogues have to be refreshed with each release, by the job that refreshes ATT&CK.
- MITRE's objects add 1.5 MB to the command line, and 1.3 MB to a bundle of the library.

## Alternatives

- **Procedures as files of their own.** Each would repeat the technique, the platform and the sources, as
  the nine scheduled task threats do now, and nobody would see the nine ways together.
- **Keeping `criticality`.** It is defined as how urgently to build detections, and an objective's
  `priority` says that. In the library it mostly repeats `severity`.
- **An actor without a source as an error or a plain warning.** Either would stop 144 library threats in
  every generated pipeline, because those run `--strict`. The finding `relation_evidence_missing` shows the
  gap, and a team that wants the rule makes it an error.
- **Free relation names.** Two people would name one link differently, and no tool could follow either.
  `related-to` with a description covers the rest.
- **ATT&CK data components on steps.** They are categories, and too coarse to say whether a rule can match.
  A task written straight into the registry is a new scheduled job too, but it logs no event 4698. Only the
  log's own name shows that.
- **ATT&CK's or another project's procedure list.** ATT&CK's 17,636 examples have no ids. The Center for
  Threat-Informed Defense lists 1,631 implementations with near copies among them. Both are sources to cite.
- **STIX as the file format.** One threat is dozens of STIX objects. Nobody could write or review them.
- **MITRE's objects by reference only.** The bundle would be a third smaller, but misp-stix, and any
  receiver that has not loaded ATT&CK, would lose the links to its techniques and groups.
- **A vulnerability as a kind of threat.** The CVE programme maintains those. A threat exploits one.
- **Fields for domains and hashes.** They change faster than the behaviour. A CTI platform manages them.
- **A `threat::1.2` with procedures only.** Users would migrate twice, and two link systems would live side
  by side.

## Unresolved questions

1. **OpenCTI and TAXII as targets.** Both could become connectors in `sharing.toml` on top of this export.
   Position: after an import into a running OpenCTI has been tried.
2. **The names** `share export`, `--form` and `assessment`.

## References

- [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html), OASIS Standard, and its
  [validator](https://github.com/oasis-open/cti-stix-validator)
- [Attack Flow](https://center-for-threat-informed-defense.github.io/attack-flow/), Center for
  Threat-Informed Defense
- [ATT&CK in STIX](https://github.com/mitre-attack/attack-stix-data)
- Catalogues: [LOLBAS](https://lolbas-project.github.io/), [GTFOBins](https://gtfobins.github.io/),
  [LOOBins](https://www.loobins.io/), [HijackLibs](https://hijacklibs.net/),
  [LOLDrivers](https://www.loldrivers.io/), [LOLRMM](https://lolrmm.io/), [OSV](https://osv.dev/),
  [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/),
  [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), [D3FEND](https://d3fend.mitre.org/)
- [misp-stix](https://github.com/MISP/misp-stix)
- opentide's [Verus skill](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md),
  and [opentide#4597](https://github.com/opentidehq/opentide/issues/4597), the inventory of what proofs would
  have caught
