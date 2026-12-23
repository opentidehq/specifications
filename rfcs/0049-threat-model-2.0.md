# RFC 0049: Threat model 2.0

- **RFC:** 0049
- **Title:** Threat model 2.0: procedures, relations to anything with an id, and a STIX 2.1 export
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-23
- **Spec:** on acceptance: `specs/objects/threat-2.0.md` (new), `specs/sharing/stix-1.0.md` (new), and the files of [section 11](#11-affected-files-on-acceptance)
- **Issue:** [specifications#337](https://github.com/opentidehq/specifications/issues/337)
- **Builds on:** [RFC 0012](0012-rule-document-shape.md) (`rule::2.0`), [RFC 0003](0003-per-key-vocabulary-versioning.md) (vocabulary revisions)
- **Related:** RFC 0048 (linting, [#293](https://github.com/opentidehq/specifications/pull/293)), RFC 0050 (objective model 2.0) and RFC 0051 (visibility, both [#340](https://github.com/opentidehq/specifications/pull/340)), RFC 0052 (threat simulation, [#338](https://github.com/opentidehq/specifications/pull/338)), all drafts, and [RFC 0040](0040-query-contracts.md) (query contracts)

## Summary

`threat::2.0` changes three things.

- **Procedures.** A threat lists the concrete ways attackers carry it out. Each has a UUID, its steps, and
  the traces each step leaves. An objective can say which of them it detects, a simulation can run one, and
  a group can be shown to use one.
- **Relations.** One list of links replaces `chaining`, `actors` and `cve`. A link can point to any
  opentide object, or to an entry of a public catalogue: an ATT&CK group, a program in LOLBAS, a malicious
  package in OSV, a CVE. It can carry a source, a confidence and dates.
- **STIX.** `opentide share export` writes the whole workspace as one STIX 2.1 bundle, up to a TLP level.

`threat::1.0` and `threat::1.1` stay valid. `opentide migrate` moves one file at a time and keeps every
UUID.

## Motivation

The public library's 246 threats hold more than the model can express.

- **One technique, many files.** Fifteen threats carry T1053.005, Scheduled Task. Nine are ways to do it on
  Windows, three say what the task is for, and three are about Azure. A rule for one of the nine says
  nothing about the other eight, but by technique all of them look covered. Of the 53 public Sigma rules
  with that tag, matching by technique claims 477 pairs of rule and procedure. By our reading 88 are right.
- **Links point the wrong way.** By our reading about 75 of 84 `enabled` and `enabling` links are backwards,
  and 11 of 63 that say one threat comes before another. 132 threats have no link at all.
- **Names come without sources.** None of the 928 actor entries has a reference. In 328 of them the same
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
          traces:
            - log: Windows Security::4698
              detail: On the target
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
- `last_seen` MUST NOT be before `first_seen`.
- A threat of kind `technique` SHOULD be one goal on one platform. A different platform or goal is a threat
  of its own, and named software or a named campaign is a threat of that kind.

### 2. Techniques

Three questions about techniques have three answers. All readers MUST use these functions.

| Function | Answer | Used for |
|----------|--------|----------|
| `claims(procedure)` | Its own `mitre_attack`, or its threat's when it has none | coverage (RFC 0050) |
| `claims(threat)` | Its own `mitre_attack`, and nothing of its procedures | coverage (RFC 0050) |
| `techniques(threat)` | `claims` of the threat and of each of its procedures. For malware, a tool or a campaign, also `claims` of every threat and procedure it `uses`, one step far | search, filters, the ATT&CK matrix, MISP tags |

- Every procedure MUST claim at least one technique.
- A threat of kind `technique` MUST have `mitre_attack` or `procedures`.
- A threat of another kind MUST have at least one of `mitre_attack`, `procedures`, or a `uses` relation
  written from either end. Four of the five campaigns written for this RFC from real reports have neither
  list: everything they do is a procedure of another threat.
- `techniques` MUST NOT be used to say that something is detected.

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
| `on` | string | no | The other machine that the step runs on (RFC 0052). |
| `traces` | list[trace] | no | What the step leaves behind. |

A trace has `log`, `detail`, or both. `log` is the name of a log in the vendor's words, such as
`Windows Security::4698` or `Sysmon::13::TargetObject`. RFC 0051 defines these names and which of your
datasets hold them. `detail` is text: what to look for there.

- A procedure has no status, severity or TLP of its own. It has its file's. A procedure that needs a
  stricter TLP goes into its own threat, linked with `variant-of`.
- In malware and in a campaign, procedures SHOULD be written in the order in which they usually first
  happen, and [the loop check](#5-checks) reads that order.
- A threat that becomes a procedure of another keeps its UUID and its techniques
  ([section 8](#8-migration)). A reference to it then resolves to the procedure, wherever a threat or a
  procedure is allowed.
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
| malware, tool, campaign | `att&ck`, `malpedia` | `att&ck::S1011` |
| program | `lolbas`, `gtfobins`, `loobins` (macOS), `lolesxi`, `hijacklibs` (planted DLLs), `loldrivers`, `lolrmm` (remote access tools), `lottunnels` | `lolbas::Certutil.exe` |
| package | `osv`, ids that start with `MAL-` | `osv::MAL-2026-2307` |
| vulnerability | `cve`, `osv` (other ids) | `cve::CVE-2025-53770` |
| test | `atomic`, `stratus`, `caldera` | `atomic::2e5eac3e-327b-4a88-a0c0-c4057039a8dd` |
| mitigation, countermeasure | `att&ck`, `d3fend` | `att&ck::M1026` |
| detection | `sigma`, `att&ck` (detection strategies) | `sigma::<rule UUID>` |
| sector, country | the `sectors` vocabulary, ISO 3166-1 alpha-2 | `country::VN` |

- Each thing SHOULD be named by the first catalogue that has it. One name for one thing keeps its links
  together.
- opentide ships each entry's id, name and address, and nothing else. Some catalogues are under the GPL,
  and their commands and rules change often. The 12 lists tried for this RFC hold 10,613 entries in 307 kB
  compressed. The editor in a browser MUST load them on demand.
- An id that a shipped catalogue does not have never blocks, because the catalogue may be newer than the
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

### 5. Checks

`opentide validate` and the editor report these. All of them read the full index, in every scope. The commit
hook and the pipelines that opentide generates run `validate --strict`, where a warning fails, so a finding
that must not block is not a warning here.

| Code | Level | When |
|------|-------|------|
| `threat_legacy_key` | error | A `threat::1.x` key |
| `threat_technique_missing` | error | [Section 2](#2-techniques)'s rule for a technique, or for another kind, is broken |
| `invalid_ref` | error | A target UUID that nothing in the workspace has |
| `relation_catalogue_unknown` | error | A catalogue that neither opentide nor `schema.toml` declares |
| `relation_ends` | error | The relation does not allow these two kinds, or the link is between a threat and its own procedure |
| `relation_to_itself` | error | Both ends are the same object |
| `relation_duplicate` | error | The same link a second time, from either end. The message names the first. Between a `threat::1.x` and a `threat::2.0` file it is `info` |
| `relation_loop` | error | A loop in `precedes`, in `variant-of` or in `derived-from`. For `precedes`, the order of the procedures of malware and of a campaign counts as links. The message lists the loop |
| `relation_evidence_unknown` | error | A key in `evidence` that the file's `references` do not have |
| `relation_description_missing` | error | `related-to` without `description` |
| `procedure_name_duplicate` | error | Two procedures of a file have the same `name` |
| `trace_log_unknown` | info | No known list of logs has this `log`. RFC 0051 defines what that means |

`opentide lint` gets a check `relations`. Its codes are in the group `hygiene` and have the level `advisory`,
which [RFC 0048](https://github.com/opentidehq/specifications/pull/293) defines: shown as a warning, and
never a failure, `--strict` included. A team can raise them to an error in `lint.toml`.

| Code | When |
|------|------|
| `relation_evidence_missing` | A relation that needs evidence has none |
| `relation_entry_unknown` | The catalogue has no such entry |
| `relation_suggested` | A step's command runs a program that a catalogue lists, and no relation names it |

RFC 0048's `technique_removed` SHOULD read threats and procedures too. In the library, 15 of 246 threats use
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
its links.

#### 7.1 The mapping

| opentide | STIX 2.1 |
|----------|----------|
| Threat | `attack-pattern`, `malware`, `tool` or `campaign`, by `kind`, with the threat's UUID |
| Procedure | `attack-pattern` with the procedure's UUID. The threat `uses` it |
| Steps | `attack-flow` and `attack-action` of [Attack Flow 2.0.0](https://center-for-threat-informed-defense.github.io/attack-flow/) |
| `mitre_attack` | `uses` to MITRE's own object, by MITRE's id |
| `killchain`, `surface` | `kill_chain_phases` (`unified-kill-chain`), `x_mitre_platforms` where ATT&CK has the platform |
| Objective, approach | `x-mitre-detection-strategy`, `x-mitre-analytic` |
| Rule | One `indicator` for each platform's query. It `implements` its approaches and `indicates` what they detect |
| `metadata.tlp`, `metadata.organisation` | TLP 2.0 marking, `created_by_ref` |
| `references.public` | `external_references` |

| Relation | `relationship_type` |
|----------|---------------------|
| `uses`, `attributed-to`, `delivers`, `targets`, `mitigates`, `derived-from`, `related-to` | the same name, which STIX defines |
| `exploits` | `exploits` from malware, `targets` from anything else, as STIX defines them |
| `same-as` | `duplicate-of` |
| `complements` | `related-to` |
| `precedes`, `enables`, `variant-of` | the same name. STIX allows names of one's own |
| `tests`, and `derived-from` to a detection | an entry of `external_references`. STIX has no object for a test or a public rule |

`description` is `description`, `confidence` is 15, 50 or 85 (the middle of STIX's Low, Medium and High),
`first_seen` and `last_seen` are `start_time` and `stop_time`, and `evidence` is `external_references`. The
relationship always goes from the relation's *From* to its *To*; the extension keeps the name the author
wrote.

| Target | STIX object |
|--------|-------------|
| `att&ck` | MITRE's own object, with its id, content and marking |
| group known only to `misp` | `intrusion-set`, with MISP's UUID |
| program | `tool`, or MITRE's own object where ATT&CK has the program |
| package `MAL-`, malware of `malpedia` | `malware` |
| vulnerability, sector, country | `vulnerability`, `identity` of class `class`, `location` |
| countermeasure | `course-of-action` |

What STIX has no property for goes into one extension,
`extension-definition--0d1cbb0e-7a0f-4f0e-8a51-1f3f7a2f9a10`, whose JSON Schema is published at
`schemas/stix/opentide-extension-1.0.json`. It holds the fields as the file writes them: the schema and
version, `kind`, `assessment`, `prerequisites`, `surface`, `traces`, `command`, `shell`, and the objective's
and approach's fields as RFC 0050 names them. A STIX key takes no `::`, so a `command` by surface is written
as a list of `surface` and `command`. A tool that ignores the extension still reads everything else.

#### 7.2 Rules

- **Ids are stable.** An object with a UUID keeps it. Every other object's id is a UUIDv5 in the namespace
  `5b0e6f0c-6f1a-4a54-9d0c-2f6f0e3a7c11` over a name built from one or more parts. In a part, `\` and `|`
  get a leading `\`, and the parts are joined with `|`. A relationship's parts are `relationship`, the id of
  its source, the relation, and the id of its target.
- **Dates come from the files.** `created` is `metadata.created` at midnight UTC. `modified` is
  `metadata.modified` at midnight plus the version as milliseconds: `n` for an integer, `a × 1,000,000 + b ×
  1,000 + c` for `a.b.c`, never before `created`. A second version on the same day is then newer. A version
  that does not fit in the day MUST be refused. A relationship has the dates of the file that wrote it, and
  an object made for a catalogue entry has one fixed date. Two exports of the same files MUST be byte for
  byte equal.
- **No ATT&CK id on a threat.** An `external_references` entry of `mitre-attack` MUST NOT be written on an
  opentide object. OpenCTI treats two attack patterns with one ATT&CK id as the same, and would put our text
  on MITRE's technique.
- **What stays home.** `metadata.author` and `contributors`, `references.internal` and `reports`, evidence
  that points to them, `setup`, `cleanup` and `on`, a rule's `tests` (RFC 0046), and what
  [sharing](../specs/sharing.md#requirements) removes from a shared rule.
- **What is above the level stays home without a trace.** An object whose TLP is above `--max-tlp`, missing
  or unknown MUST NOT be in the bundle, and neither may any link, list entry or id that names it.
  [Section 9](#9-what-is-proved) proves it.
- **It says what it left out.** The command MUST print on standard error how many objects and links it left
  out, and for which reason. That goes to the person who runs it, never into the bundle.
- **Text is checked, not changed.** When a text that would be exported contains the UUID of a withheld
  object, the export MUST write nothing and fail with `share_text_names_withheld`, which names the file and
  the field. Names are not checked, because a name can be an ordinary word.

#### 7.3 OpenCTI

OpenCTI refuses relationships its own model does not have, such as an attack pattern that `uses` another.
`--form opencti` writes the same bundle with these changes: a procedure is `subtechnique-of` its threat,
the other way round; any other link that OpenCTI has no name for becomes `related-to`, with the real name in
brackets at the start of its description. OpenCTI has no type for detection strategies and analytics. The
list of links it allows is taken from its source, by version.

#### 7.4 What was tried

A script converted the library, exported it with its objectives and rules, and read it back.

| Question | Result |
|----------|--------|
| Is it valid? | 2,553 objects. The OASIS validator finds no error, and all 21 attack flows fit their schema |
| Is anything lost? | 232 of 232 threats read back equal, apart from what stays home, and so do 19 threats written from five real reports |
| Is it stable? | Two exports are identical |
| OpenCTI | Its source allows 822 of 1,665 links as they are and all of them in the OpenCTI form |
| MISP | misp-stix reads all 253 threats and procedures as galaxy clusters. It skips strategies, analytics and flows |

No bundle has been imported into a running OpenCTI or MISP.

### 8. Migration

`opentide migrate` turns a `threat::1.x` file into `threat::2.0`, with the rules of
[versioning](../specs/versioning.md): it is asked for, goes forward only, and does not change
`metadata.version`.

| `threat::1.x` | `threat::2.0` |
|---------------|---------------|
| — | `kind: technique` |
| `criticality` | Dropped, and listed in the report |
| `threat.terrain` | `prerequisites` |
| `severity`, `viability`, `impact`, `leverage` | Moved into `assessment` |
| `killchain` | A list |
| `cve[]`, which opentide reads although the 1.x specs do not list it | `exploits`, `cve::<id>` |
| `actors[]` | `used-by`, with `sighting` in the description. The same group from ATT&CK and MISP becomes one link, to ATT&CK |
| `actors[].references` | Added to `references.public` when missing, and named in `evidence` |
| `chaining`: `precedes`, in either spelling | `precedes` |
| `chaining`: `succeeds` | `follows` |
| `chaining`: `implements`, `implemented` | `variant-of`, `has-variant` |
| `chaining`: `synergize` | `related-to` |
| `chaining`: `enabled`, `enabling` | `enabled-by`, `enables`. Listed for review |

- A link that another `threat::2.0` file of the workspace already has MUST NOT be written again. Its
  description MUST be added to the entry that stays, so no text is lost. The files are read in path order.
- The report MUST list what a reader has to decide: every `enabled` and `enabling`, every relation without
  evidence, and the CVEs, software and programs that the text names and no relation does.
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
verifies, and Verus refused each of 13 versions with a planted mistake. The model is in the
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
        forall|i: int| 0 <= i < e.len()
            ==> exists|k: int| 0 <= k < r.first.len() && same_link(e[r.first[k]], e[i]);
```

The graph, the counts, `relation_duplicate` and the export all read this result. `opposite` is a match over
the closed list, and the proof needs `opposite(opposite(r)) == r` for each name.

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

It ends on every input, so no graph can hang the editor. An order and a loop exclude each other, which is a
lemma of the trial, so an error is never a false alarm. `variant-of` and `derived-from` use the same
function. The explorer and generated documents draw a campaign in this order.

**3. No object above the level leaves, and nothing in the bundle names one.**
`opentide_connectors::share::stix::release`

```rust
pub enum End { Object(usize), Public, Unknown }  // of the workspace; of a catalogue; an id nothing has

spec fn within(tlp: Option<Tlp>, max: Tlp) -> bool { tlp is Some && tlp->0 <= max }
spec fn may_leave(tlp: Seq<Option<Tlp>>, max: Tlp, x: End) -> bool {
    match x {
        End::Object(i) => i < tlp.len() && within(tlp[i], max),
        End::Public => true,
        End::Unknown => false,
    }
}

pub fn release(tlp: &[Option<Tlp>], links: &[(End, End)], max: Tlp) -> (r: Released)
    ensures
        forall|i: usize| r.objects@.contains(i) <==> i < tlp.len() && within(tlp[i], max),
        forall|j: usize| r.links@.contains(j) <==> j < links.len()
            && may_leave(tlp@, max, links[j].0) && may_leave(tlp@, max, links[j].1),
        increasing(r.objects@), increasing(r.links@);
```

A TLP that is missing or not one of the five is `None` and never leaves. The proof covers what `release` is
given, so three things around it matter:

- Every field that holds a UUID MUST reach `release` as a link: a relation's `target`, `objective.threats`,
  `detects`, `correlates.approaches`, `implements`, `covered_by`, and the list of a threat's procedures.
  These fields carry a role in the schema, as techniques do today, and a test over the schema fails on a
  UUID field without one.
- The bundle writer MUST take a `Released`, which only `release` can build. Then no code path writes what
  was not released.
- An end-to-end test marks each fixture `red` in turn and looks for its UUID in the bytes of the bundle.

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
function MUST use the shared escape table, `opentide_core::escape`.

**Not proved, and why.**

| Property | Held by |
|----------|---------|
| Reading a bundle back gives the same document | A property test over generated documents, and the library. The writer is serde over JSON, which Verus does not reach (rule 4 of the [Verus skill](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md)). The exporter takes a document apart field by field without `..`, so a new field that nobody exports or lists as staying home does not compile |
| A migration loses no text | A property test: every text of the 1.x file is in the 2.0 file or in the report |
| `claims` and `techniques` | Unit tests. The specification would repeat the code (rule 1) |
| Which kinds a relation joins | A test of each pair in the table (rule 3) |

RFC 0050 holds the proof that coverage counts only named procedures, and that folding or merging files
cannot raise it. RFC 0052 holds the one that commands without `cleanup` never run.

### 10. Other surfaces

- The explorer and generated documents show procedures under their threat, and relations on both ends.
- `get_chaining` of the MCP server becomes `get_relations`, for any object, a procedure included.
  `get_chaining` stays for one minor release with the same answer.
- MISP sharing keeps its form. A `threat::2.0` event takes its threat level from `assessment.severity`, its
  technique tags from `techniques`, and its threat actors from the groups of `used-by` and `attributed-to`.
  Procedures are in the attached YAML.
- A deploy, a rule's fingerprint and drift do not read a threat, and do not change.

### 11. Affected files on acceptance

- `specs/objects/threat-2.0.md` (new): sections 1 to 6 and 8. `threat-1.0.md` and `threat-1.1.md`: a note
  that they are superseded.
- `specs/sharing/stix-1.0.md` (new): section 7. `specs/sharing.md`: `export`, and that it needs no block.
  `specs/sharing/misp-1.0.md`: section 10.
- `specs/versioning.md`: the reader's table. `specs/metadata.md`: UUIDs of procedures.
  `specs/validation.md`: the codes of section 5, those of lint included.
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

`threat::2.0`, `objective::2.0` and `rule::2.0` are registered in the same release. An approach's `detects`
needs procedures, and a procedure alone gives nobody coverage.

## Drawbacks

- Files get longer. A threat with nine procedures and their traces is several hundred lines.
- Writing procedures is work: someone has to read the sources of each threat once. An agent can draft it, and
  a person has to review it.
- Filters on `criticality` stop working on migrated threats.
- 596 actor links of the library have no source and get a lint finding each until someone adds one.
- A threat whose `kind` changes gets a new STIX id, because the type is part of the id. A receiver then has
  both, and has to delete the old one.
- The catalogues have to be refreshed with each release, by the job that refreshes ATT&CK.

## Alternatives

- **Procedures as files of their own.** Each would repeat the technique, the platform and the sources, as
  the nine scheduled task threats do now, and nobody would see the nine ways together.
- **Free relation names.** Two people would name one link differently, and no tool could follow either.
  `related-to` with a description covers the rest.
- **ATT&CK data components on steps.** They are categories, and too coarse to say whether a rule can match.
  A task written straight into the registry is a new scheduled job too, but it logs no event 4698. Only the
  log's own name shows that.
- **ATT&CK's or another project's procedure list.** ATT&CK's 17,636 examples have no ids. The Center for
  Threat-Informed Defense lists 1,631 implementations with near copies among them. Both are sources to cite.
- **STIX as the file format.** One threat is dozens of STIX objects. Nobody could write or review them.
- **A vulnerability as a kind of threat.** The CVE programme maintains those. A threat exploits one.
- **Fields for domains and hashes.** They change faster than the behaviour. A CTI platform manages them.
- **A `threat::1.2` with procedures only.** Users would migrate twice, and two link systems would live side
  by side.

## Unresolved questions

The first three are choices for the maintainer. The text above takes the position given here.

1. **Do procedures belong in the threat's file?** Position: yes, for the reason under Alternatives.
2. **May `criticality` go?** It is defined as how urgently to build detections, and an objective's
   `priority` says that. Position: yes.
3. **May an actor without a source block?** An error, or a warning under `--strict`, would stop 144 library
   threats in every generated pipeline. Position: it is shown as a warning and never blocks, and a team can
   make it an error.
4. **`advisory`.** The level comes with RFC 0048. If that is not accepted first, this RFC adds it.
5. **Commands on steps.** RFC 0052 proposes `command`, `on`, `setup`, `cleanup` and `shell`. If it is not
   accepted, these five fields leave this RFC too, and `command` stays text.
6. **Log names.** `log` waits for RFC 0051. Without it a trace keeps `detail` alone.
7. **OpenCTI and TAXII as targets.** Both could become connectors in `sharing.toml` on top of this export.
   Position: after an import into a running OpenCTI has been tried.
8. **The names** `share export`, `--form` and `assessment`.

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
