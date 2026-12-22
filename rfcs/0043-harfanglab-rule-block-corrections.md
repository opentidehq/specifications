# RFC 0043: HarfangLab 6.3 rule block corrections

- **RFC:** 0043
- **Title:** HarfangLab 6.3 rule block corrections: OR groups, event log services, null and number values, rule name length, structured YARA on several systems, and blocking only when stable
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-22
- **Accepted:** not yet. The normative text, once accepted, is:
  - [specs/platforms/harfanglab-1.0.md](../specs/platforms/harfanglab-1.0.md) 1.12 (`platform::harfanglab::1.0`, schema id unchanged);
  - [specs/validation.md](../specs/validation.md) 1.38 and [specs/platforms/index.md](../specs/platforms/index.md) 1.27.
- **Issue:** [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227) (epic: align HarfangLab deployment, Sigma and YARA support with HarfangLab 6.3), and [specifications#68](https://github.com/opentidehq/specifications/issues/68) (the HarfangLab Sigma and YARA dialects), whose answer on Sigma selections this RFC corrects.
- **Implementation:** opentide issues [#4204](https://github.com/opentidehq/opentide/issues/4204) (OR groups), [#4205](https://github.com/opentidehq/opentide/issues/4205) (services), [#4215](https://github.com/opentidehq/opentide/issues/4215) (blocking when not stable; pull request [#4291](https://github.com/opentidehq/opentide/pull/4291)), [#4219](https://github.com/opentidehq/opentide/issues/4219) (name length; pull request [#4239](https://github.com/opentidehq/opentide/pull/4239)), [#4220](https://github.com/opentidehq/opentide/issues/4220) (null and number values; pull request [#4279](https://github.com/opentidehq/opentide/pull/4279)), [#4222](https://github.com/opentidehq/opentide/issues/4222) (structured YARA).
- **Related:** [RFC 0036](0036-sigma-language.md) (the Sigma language and its `harfanglab` dialect), [RFC 0015](0015-yara-language.md) (the HarfangLab YARA profile), [RFC 0042](https://github.com/opentidehq/specifications/pull/238) (the deploy side of the same epic: source ids, YARA file ids, drift), [RFC 0041](0041-pull-request-staging.md) (pull-request staging, unchanged here), [RFC 0028](0028-sysdig-live-tenant-corrections.md) (the same exercise for Sysdig).

## Summary

The HarfangLab block, `configurations.harfanglab` (`platform::harfanglab::1.0`, display name **HarfangLab**, identifier `harfanglab`), was written from HarfangLab's console documentation as opentidehq/coretide transcribed it. A HarfangLab 6.3.25 tenant, its 6.3 documentation, and the rules HarfangLab ships with it (2,521 Sigma rules and 794 YARA files) contradict it in six places:

1. 755 stock Sigma rules use a selection that is a list of maps (an OR of groups), which the block cannot write ([#4204](https://github.com/opentidehq/opentide/issues/4204));
2. 32 use `logsource.service` (Windows event log channels), which the block refuses, and the `event_data.*` and `user_data.*` fields they test warn ([#4205](https://github.com/opentidehq/opentide/issues/4205));
3. a Sigma rule name over 100 characters validates, then the tenant answers the deploy with an HTTP 500 page ([#4219](https://github.com/opentidehq/opentide/issues/4219));
4. a selection `value` cannot be `null` or a list holding numbers, which 6 stock rules use, and a decimal in a comparison validates but the tenant refuses it ([#4220](https://github.com/opentidehq/opentide/issues/4220));
5. the decomposed YARA form takes one OS, where at least 51 stock files name several, requires `strings`, which 20 have none of, and takes a score only as a severity word ([#4222](https://github.com/opentidehq/opentide/issues/4222));
6. a rule with `action: Alert & Block` deploys as experimental by default, and HarfangLab never blocks with a rule that is not stable, so it only alerts, with no sign of it ([#4215](https://github.com/opentidehq/opentide/issues/4215)).

The API surface does not change: deploy still writes `SigmaRule` and `YaraFile` under `/api/data/threat_intelligence/`, by `metadata.uuid` for a Sigma rule (the YARA file id is [RFC 0042](https://github.com/opentidehq/specifications/pull/238)'s). No other HarfangLab API is used. The change is **additive** for every block that validates today except one: a Sigma rule whose `name` is over 100 characters now fails `harfanglab_sigma_name`, which the tenant refused already. The schema id stays `platform::harfanglab::1.0`, and the spec moves from 1.11 to 1.12.

## Motivation

Detection engineers who port HarfangLab's own Sigma rules, or write rules like them, cannot express a third of them, and a rule meant to block can deploy as one that only alerts. The table pairs each 1.11 statement with what HarfangLab does and what 1.12 specifies.

| harfanglab-1.0 1.11 | What HarfangLab does (6.3.25) | Consequence under 1.11 | harfanglab-1.0 1.12 |
|---------------------|-------------------------------|------------------------|---------------------|
| "A selection is one AND map. There are no OR lists of maps" | 755 of 2,521 stock Sigma rules use a list of maps under one selection name | Those rules cannot be written; some can be rewritten as several selections, most not without changing `condition` | `group` on selection entries; a list of maps per name ([§4](#4-block-fields)) |
| "A `service` in `logsource` is not part of the catalogue and is not checked"; the model has no `service` key | The 6.3 documentation lists eight Windows event log services, and the tenant accepts them; 32 stock rules use one | The key is refused; `category` is required where the stock rule has none | `logsource.service`, `category` optional beside it ([§4](#4-block-fields)) |
| Fields are checked against the (product, category) catalogue | Event log rules test `event_data.*` and `user_data.*` members | Every such field is `sigma_unknown_field` | Both prefixes accepted ([§5](#5-validation)) |
| No limit on the Sigma rule name | A name over 100 characters is answered with an HTTP 500 page | `validate` passes; deploy fails with an unreadable page | `harfanglab_sigma_name` ([§5](#5-validation)) |
| `value`: string, number, boolean, or a list of those | `null` is accepted and used by stock rules; numbers appear in lists; a decimal with `gt` is refused | `null` and number lists are refused by the model; a decimal comparison validates and fails on deploy | `null` and lists of strings, numbers, and `null`; `sigma_comparison_decimal` ([§5](#5-validation)) |
| `meta.os`: one string | At least 51 stock YARA files name several systems | A rule for Windows and Linux is two rules | One OS or a list ([§4](#4-block-fields)) |
| `strings`: required | 20 stock YARA files have no `strings:` section (a condition on modules alone) | Those rules cannot be written in the decomposed form | `strings` optional ([§4](#4-block-fields)) |
| `meta.score`: a severity word, `Critical` → 90 | Stock files write numeric scores, critical ones 100 | A score other than 10, 30, 50, 70, 90 cannot be written | An integer from 0 to 100 beside the words ([§6](#6-derived-fields)) |
| `action` maps to `global_state`; `maturity` defaults to `Experimental` | HarfangLab blocks or quarantines only with a stable rule | `action: Alert & Block` with the default maturity deploys a rule that only alerts | The advisory `harfanglab_block_not_stable` ([§5](#5-validation)) |

Choices, with their reasons:

- **One schema id.** Every block that validates today means the same under 1.12, but the 100-character name, which the tenant already refused. [AGENTS.md](../AGENTS.md) calls a new refusal of a value that never deployed a correction, not a breaking object change ([RFC 0027](0027-datadog-live-tenant-corrections.md) corrected Datadog in place on the same ground).
- **`group` on the entries, not a nested list.** The block's selections are a flat list of `name`, `field`, `value`, and `modifiers`, which the editor, the validator's diagnostic positions ([where a diagnostic is reported](../specs/platforms/harfanglab-1.0.md#where-a-diagnostic-is-reported)), and the assembly already key on. A `group` beside `name` keeps that shape: an existing block is unchanged, and a group is one more key per entry. A nested list of maps would give each selection two shapes to read and report on.
- **Mixing grouped and ungrouped entries under one name is refused.** Such a name is neither one map nor a list of maps; guessing (the ungrouped entries as a group of their own, or added to every group) would deploy a rule other than the one written.
- **A duplicate key is refused by deploy too.** Today the validator reports `sigma_duplicate_key`, but compile keeps the last entry. With groups there are more ways to lose an entry, so the grouping deploy uses is one function that either places every entry exactly once or refuses ([§7](#7-request)).
- **Four services, the rest a warning.** The evidence names four of the eight services (security, system, PowerShell, Defender). The other four documented spellings are not transcribed, so they are a warning until they are, never an error: an author who writes one of them still deploys ([unresolved question 1](#unresolved-questions)).
- **Several OS in one meta line.** `os = "Windows,Linux"` follows how `context` already joins values with commas. Whether HarfangLab reads a comma-joined `os` the way it reads `context` is not confirmed against stock files ([unresolved question 3](#unresolved-questions)).
- **The severity scores stay.** `Critical` keeps 90, as the [severity table](../specs/platforms/harfanglab-1.0.md#action-maturity-and-confidence) has it, although stock files use 100 for critical: an author who wants 100 now writes it. Moving the defaults would change the score of every deployed YARA rule; it is left for later ([unresolved question 4](#unresolved-questions)).
- **An advisory for blocking, not an error.** A rule that blocks only when stable is a valid rule: an author may deploy it as testing first, on purpose. The warning says what HarfangLab will do.

## Research

### Sources

| Label | Source | Date |
|-------|--------|------|
| `[live]` | A HarfangLab 6.3.25 development tenant, written and read through the API with scratch rules | 2026-12 (the epic's findings, [opentide#4227](https://github.com/opentidehq/opentide/issues/4227)) |
| `[docs]` | HarfangLab 6.3.25 documentation | 2026-12 |
| `[stock]` | The rules HarfangLab ships with 6.3.25: 2,521 Sigma rules and 794 YARA files, run through opentide's checks at `development` db5413b89 | 2026-12 |
| `[coretide]` | opentidehq/coretide `Framework/Meta Schemas/Sub Schemas/MDR Systems Deployment/HarfangLab.yaml` at `dd66cb3` (EUPL-1.2), the source of the 1.10 catalogue | 2026-09-09 |

### Transport and authentication

Unchanged from 1.11: HTTPS to the manager's `url`, an API token in the `Authorization` header, the tenant's `source_id` sent with each rule. The source keys are [RFC 0042](https://github.com/opentidehq/specifications/pull/238)'s.

| Endpoint | Auth | Used for | Error shape |
|----------|------|----------|-------------|
| `/api/data/threat_intelligence/SigmaRule/` | `Authorization: Token <api_token>` | Sigma rule create, update, read, delete | JSON `detail`; an HTML page for some failures (the 500 of finding 3) |
| `/api/data/threat_intelligence/YaraFile/` | same | YARA file create, update, read, delete | JSON `detail` |

### Findings

| # | Finding | Source | Spec change |
|---|---------|--------|-------------|
| F1 | 755 of 2,521 stock Sigma rules use a selection that is a list of maps | `[stock]` | `group` ([#4204](https://github.com/opentidehq/opentide/issues/4204)) |
| F2 | The documentation lists eight Windows event log services for `logsource.service`; the tenant accepts them; 32 stock rules use one | `[docs]`, `[live]`, `[stock]` | `logsource.service` ([#4205](https://github.com/opentidehq/opentide/issues/4205)) |
| F3 | Event log rules test `event_data.*` and `user_data.*` fields | `[stock]`, `[live]` | prefixes accepted ([#4205](https://github.com/opentidehq/opentide/issues/4205)) |
| F4 | A Sigma rule name over 100 characters is answered with an HTTP 500 page | `[live]` | `harfanglab_sigma_name` ([#4219](https://github.com/opentidehq/opentide/issues/4219)) |
| F5 | A decimal compared with `gt` is refused | `[live]` | `sigma_comparison_decimal` in [sigma-1.0](../specs/languages/sigma-1.0.md) ([#4220](https://github.com/opentidehq/opentide/issues/4220)) |
| F6 | `null` is accepted as a selection value; 6 stock rules need `null` or numbers in a list | `[live]`, `[stock]` | `null`, number lists ([#4220](https://github.com/opentidehq/opentide/issues/4220)) |
| F7 | At least 51 stock YARA files name several OS; 20 have no `strings:` section; critical files score 100 | `[stock]` | OS list, optional `strings`, integer score ([#4222](https://github.com/opentidehq/opentide/issues/4222)) |
| F8 | HarfangLab blocks and quarantines only with a stable rule; it also promotes a testing rule to stable by itself | `[docs]` | `harfanglab_block_not_stable` ([#4215](https://github.com/opentidehq/opentide/issues/4215)); the promotion is drift's, not this RFC's |

### What the sources leave open

- The spelling of the four documented services that are not transcribed (unresolved question 1).
- Whether `event_data.*` and `user_data.*` mean anything outside Windows (question 2).
- How HarfangLab reads a comma-joined meta `os` (question 3).
- Whether HarfangLab's default scores should follow its stock files (question 4).
- Which fields apply under a `service` with no `category` (question 5).

### Reproducing

F1, F2, F6 and F7 come from running opentide's checks at `development` db5413b89 over the rules a 6.3.25 manager ships, as the issues record. F3, F4 and F5 come from writing scratch rules to a 6.3.25 development tenant. F8 is HarfangLab's 6.3.25 documentation. The [test plan](#test-plan) re-runs each.

## Detailed design

Where this RFC and [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) differ, the spec wins.

### 1. Affected specs

| Path | Version | Change |
|------|---------|--------|
| [specs/platforms/harfanglab-1.0.md](../specs/platforms/harfanglab-1.0.md) | 1.11 → 1.12 | Requirements, block fields, the assembled document, services and event data fields, four constraint codes, the advisories section, examples, fixtures |
| [specs/validation.md](../specs/validation.md) | 1.37 → 1.38 | The four codes and their invalid fixtures, the advisory, the checker paragraph |
| [specs/platforms/index.md](../specs/platforms/index.md) | 1.26 → 1.27 | The `harfanglab` row names `harfanglab_sigma_name` |
| [specs/languages/sigma-1.0.md](../specs/languages/sigma-1.0.md) | unchanged here | `sigma_comparison_decimal` is added by its own change ([specifications#239](https://github.com/opentidehq/specifications/pull/239)) |
| Vocabularies | none | — |

### 2. Complete block

Every key the spec defines, in two blocks since a block is one kind. The Sigma block equals [fixtures/platforms/harfanglab-sigma-groups.yaml](../fixtures/platforms/harfanglab-sigma-groups.yaml); `logsource.category` is left out, as the stock event log rules leave it out, and is shown in the [minimal block](#3-minimal-block).

```yaml
configurations:
  harfanglab:
    enabled: true                          # shared key
    schema: platform::harfanglab::1.0      # shared key
    status: STAGING                        # shared key
    maturity: Stable                       # Stable | Testing | Experimental → hl_status
    confidence: Strong                     # Weak | Moderate | Strong → rule_confidence_override
    action: Alert                          # Alert | Alert & Block | Alert, Block & Quarantine → global_state
    tags:                                  # Sigma tags
      - attack.initial_access
      - attack.t1078
    sigma:
      logsource:
        product: windows                   # windows | linux | macos
        service: security                  # new: optional; category optional beside it
      selections:
        - name: logon
          field: EventID
          value:                           # new: numbers in a list
            - 4624
            - 4625
        - name: account
          group: machine                   # new: an OR group within the name
          field: event_data.TargetUserName # new: event_data.* accepted
          value: "$"
          modifiers:
            - endswith
        - name: account
          group: anonymous
          field: event_data.TargetUserName
          value: ANONYMOUS LOGON
        - name: account
          group: anonymous
          field: event_data.WorkstationName
          value: null                      # new: null matches an empty or absent field
      condition: logon and not account
      false_positives:
        - Service accounts that log on interactively
```

The YARA block equals [fixtures/platforms/harfanglab-yara-multi-os.yaml](../fixtures/platforms/harfanglab-yara-multi-os.yaml) (`strings` is left out, which is new; [fixtures/platforms/harfanglab-yara.yaml](../fixtures/platforms/harfanglab-yara.yaml) shows it):

```yaml
configurations:
  harfanglab:
    enabled: true
    schema: platform::harfanglab::1.0
    status: STAGING
    maturity: Stable                       # a blocking action needs Stable (harfanglab_block_not_stable)
    confidence: Moderate
    action: "Alert & Block"
    tags:
      - attack.defense_evasion
      - attack.t1027
    yara:
      meta:
        context:                           # file is rewritten per OS: file.pe,file.elf
          - file
          - memory
        os:                                # new: one OS or a list without duplicates
          - Windows
          - Linux
        arch:
          - x64
        score: 100                         # new: an integer from 0 to 100, or a severity word
        classification: packer
      imports:
        - math
      condition: |
        math.entropy(0, filesize) > 7.9
```

### 3. Minimal block

```yaml
configurations:
  harfanglab:
    schema: platform::harfanglab::1.0
    status: STAGING
    sigma:
      logsource:
        product: windows
        category: process_creation
      selections:
        - name: selection
          field: Image
          value: cmd.exe
      condition: selection
```

It sends a `SigmaRule` with `global_state: alert`, `hl_status: experimental`, `rule_confidence_override: moderate`, and the level from `response.alert_severity`, as 1.11 did. A block with only the shared keys still validates and does not deploy.

### 4. Block fields

New or changed rows are marked; the others are unchanged from 1.11.

| Key | Type | Required | Default | Allowed values | Vendor property | Notes |
|-----|------|----------|---------|----------------|-----------------|-------|
| `maturity` | string | no | `Experimental` | `Stable`, `Testing`, `Experimental` | `hl_status` | Blocking needs `Stable` (advisory) |
| `confidence` | string | no | `Moderate` | `Weak`, `Moderate`, `Strong` | `rule_confidence_override` | |
| `action` | string | no | `Alert` | `Alert`, `Alert & Block`, `Alert, Block & Quarantine` | `global_state` | |
| `tags` | list[string] | no | — | | Sigma `tags`, YARA meta `tags` | |
| `sigma.logsource.product` | string | yes | — | catalogue products | Sigma `logsource.product` | |
| `sigma.logsource.category` | string | **yes, unless `service`** | — | catalogue categories | Sigma `logsource.category` | Changed |
| `sigma.logsource.service` | string | no | — | non-empty; four listed, others a warning | Sigma `logsource.service` | **New** |
| `sigma.selections[].name` | string | yes | — | | Sigma selection name | |
| `sigma.selections[].group` | string | no | — | non-empty | none (position in the list of maps) | **New** |
| `sigma.selections[].field` | string | yes | — | catalogue fields, `event_data.*`, `user_data.*` | Sigma field | Prefixes new |
| `sigma.selections[].value` | string, integer, float, boolean, null, or a list of string, integer, float, and null | yes | — | | Sigma value | `null` and number lists new |
| `sigma.selections[].modifiers` | list[string] | no | `[]` | the 21 modifiers | Sigma modifiers | |
| `sigma.condition` | string | yes | — | Sigma 2.1.0 condition | Sigma `detection.condition` | |
| `sigma.false_positives` | list[string] | no | — | | Sigma `falsepositives` | |
| `yara.signature` | string | one form | — | a YARA text | `content` | |
| `yara.meta.context` | list[string] | yes (decomposed) | — | `file`, `memory`, `file.pe`, `file.elf`, `file.macho` | meta `context` | `file` rewritten per OS, in order |
| `yara.meta.os` | string or list[string] | yes (decomposed) | — | `Windows`, `MacOS`, `Linux`; a list non-empty, no duplicates | meta `os` | **List new** |
| `yara.meta.arch` | list[string] | no | — | | meta `arch` | |
| `yara.meta.score` | string or integer | no | from `response.alert_severity` | a severity word, or 0 to 100 | meta `score` | **Integer new** |
| `yara.meta.classification` | string | no | — | | meta `classification` | |
| `yara.strings` | string | **no** | — | | the `strings:` section | **Optional new** |
| `yara.condition` | string | yes (decomposed) | — | | the `condition:` section | |
| `yara.imports` | list[string] | no | — | language modules | `import` lines | |

How groups become the detection:

| Entries of one `name` | Detection value |
|-----------------------|-----------------|
| none with `group` | one map, the entries merged in order |
| all with `group` | a list of maps, one per distinct group in the order each first appears, each the group's entries merged in order |
| some with `group`, some without | refused: `harfanglab_sigma_group_mixed` |

### 5. Validation

| Code | Source | Severity | Trigger | Message gist | Failing example | Invalid fixture |
|------|--------|----------|---------|--------------|-----------------|-----------------|
| `harfanglab_sigma_name` | tenant `[live]` | error | A Sigma block's rule `name` over 100 characters, counted as Unicode scalar values | HarfangLab takes a Sigma rule name of at most 100 characters; this one has N | a 101-character `name` | [rule-harfanglab-sigma-name-length.yaml](../fixtures/invalid/rule-harfanglab-sigma-name-length.yaml) |
| `harfanglab_sigma_group_mixed` | opentide | error | Under one selection `name`, an entry with `group` and one without | selection X mixes entries with and without `group` | `name: s` twice, one with `group: a` | [rule-harfanglab-sigma-group-mixed.yaml](../fixtures/invalid/rule-harfanglab-sigma-group-mixed.yaml) |
| `harfanglab_yara_os` | opentide | error | A `meta.os` list that is empty or names an OS twice | meta.os is empty or names an OS twice | `os: [Windows, Windows]` | [rule-harfanglab-yara-os-duplicate.yaml](../fixtures/invalid/rule-harfanglab-yara-os-duplicate.yaml) |
| `harfanglab_yara_score` | opentide | error | An integer `meta.score` outside 0 to 100 | meta.score N is not from 0 to 100 | `score: 101` | [rule-harfanglab-yara-score-range.yaml](../fixtures/invalid/rule-harfanglab-yara-score-range.yaml) |
| `harfanglab_block_not_stable` | vendor docs | warning (advisory) | `action` is `Alert & Block` or `Alert, Block & Quarantine`, and `maturity` is not `Stable` | HarfangLab blocks or quarantines only with a stable rule, so the agent only alerts | `action: Alert & Block` with no `maturity` | none: an advisory never fails |
| `sigma_duplicate_key` | Sigma language | error | The same field with the same modifiers twice under one name and group | unchanged, and deploy now refuses the block too | two `Image|endswith` in one group | (Sigma language fixtures) |
| `sigma_comparison_decimal` | tenant `[live]`, via [sigma-1.0](../specs/languages/sigma-1.0.md) | error under the `harfanglab` dialect | A decimal value with `gt`, `gte`, `lt`, or `lte` | defined by [specifications#239](https://github.com/opentidehq/specifications/pull/239) | `value: 1.5` with `gt` | `fixtures/languages/sigma/invalid/sigma_comparison_decimal.harfanglab.sigma` |
| `sigma_unknown_logsource` | catalogue | warning | A `service` outside the four listed (also a product or category outside the catalogue, as before) | service not confirmed for HarfangLab | `service: sysmon` | none: a warning |
| `sigma_unknown_field` | catalogue | warning | A field outside its pair, now never one under `event_data.` or `user_data.` | unchanged | `ImagePath` under `process_creation` | none: a warning |

The existing codes (`harfanglab_rule_kind`, `harfanglab_yara_form`, `harfanglab_yara_section_header`, `harfanglab_yara_import`, `harfanglab_yara_rule_name`, `harfanglab_yara_context`, the Sigma and YARA language codes) are unchanged. Each invalid fixture's first line names its code. The fixture checker (`scripts/object_fixtures.py`) applies the four new constraint codes; `harfanglab_sigma_name` reads the rule's `name`.

### 6. Derived fields

Unchanged: the Sigma title, id, author, description, status, level, tags, and false positives; the YARA rule name, meta `id`, author, dates, and references. New or changed:

| Derived | From | 1.12 |
|---------|------|------|
| Sigma `logsource.service` | `sigma.logsource.service` | Written after `product` and `category` when set |
| Sigma `detection.<name>` | the entries of that name | A list of maps when they carry `group` ([§4](#4-block-fields)); group names are not written |
| A `null` value | `value: null` | Written `null` |
| A list value | `value: [...]` | Numbers and `null` unquoted, strings quoted |
| YARA meta `os` | `meta.os` | A list joined with commas: `os = "Windows,Linux"` |
| YARA meta `context` | `meta.context`, `meta.os` | `file` becomes each OS's context, in the order of `os`: `file.pe,file.elf` |
| YARA meta `score` | `meta.score`, else `response.alert_severity` | An integer is written as it is; a word maps through the severity table (`Critical` 90, unchanged) |
| YARA `strings:` section | `strings` | Left out when `strings` is absent |

### 7. Request

The YAML-to-wire mapping is unchanged from 1.11 but for the derived fields above:

| Block | `SigmaRule` body member |
|-------|-------------------------|
| rule `name` | `name` (at most 100 characters) |
| the assembled Sigma document | `content` |
| tenant source | `source_id` |
| `DISABLEMENT` | `enabled: false`, `global_state: disabled` |
| `action` | `global_state`, `block_on_agent`, `quarantine_on_agent` |
| `maturity` | `hl_status` |
| `confidence` | `rule_confidence_override` |
| `response.alert_severity` | `rule_level_override` |

The update deploy sends for the complete Sigma block, `PUT {url}/api/data/threat_intelligence/SigmaRule/00000000-0000-4000-8003-000000000431/` with `Authorization: Token <api_token>` and `Content-Type: application/json`:

```json
{
  "name": "HarfangLab Sigma rule with OR groups",
  "content": "title: HarfangLab Sigma rule with OR groups\nid: 00000000-0000-4000-8003-000000000431\ndescription: |-\n    HarfangLab Sigma rule on the Windows security event log, with OR groups,\n    a number list, and a null value (platform::harfanglab::1.0, 1.12).\nstatus: stable\ntags:\n    - attack.initial_access\n    - attack.t1078\nlogsource:\n    product: windows\n    service: security\ndetection:\n    logon:\n        EventID:\n            - 4624\n            - 4625\n    account:\n        -   event_data.TargetUserName|endswith: $\n        -   event_data.TargetUserName: ANONYMOUS LOGON\n            event_data.WorkstationName: null\n    condition: logon and not account\nfalsepositives:\n    - Service accounts that log on interactively\nlevel: medium\n",
  "source_id": "<source_id>",
  "enabled": true,
  "global_state": "alert",
  "hl_status": "stable",
  "block_on_agent": false,
  "quarantine_on_agent": false,
  "rule_confidence_override": "strong",
  "rule_level_override": "medium",
  "overwrite": true
}
```

A `404` on that `PUT` is followed by a `POST` to `{url}/api/data/threat_intelligence/SigmaRule/` with the same body and `"id": "00000000-0000-4000-8003-000000000431"`; a `DELETION` is `DELETE` at the `PUT` address. The body's members and their order are opentide's compiler's at `24cfd23`; the `content` whitespace and quoting are its YAML writer's, so the document above shows the keys and their order, not bytes. HarfangLab has no request goldens in this repository; adding them is [unresolved question 6](#unresolved-questions). The YARA file requests are [RFC 0042](https://github.com/opentidehq/specifications/pull/238)'s; this RFC changes only their `content`.

The detection deploy sends is built by one function, which either places every selection entry exactly once, under its own name and group, with names, groups, and fields in the block's order and nothing added, or refuses the compile when two entries share name, group, field, and modifiers. opentide proves that function with Verus ([#4204](https://github.com/opentidehq/opentide/issues/4204)); the editor checks the same document ([the assembled document](../specs/platforms/harfanglab-1.0.md#the-assembled-document)).

### 8. Tenant setup

Unchanged by this RFC (the per-kind source keys are [RFC 0042](https://github.com/opentidehq/specifications/pull/238)'s):

```toml
[platform]
enabled = true
name = "HarfangLab"

[[tenants]]
name = "harfanglab-prod"
strategies = ["RELEASE"]
[tenants.setup]
ssl = true
url = "https://manager.example"
api_token = "$HARFANGLAB_API_TOKEN"
source_id = "11111111-2222-4333-8444-555555555555"
```

| Setup key | Required | Meaning |
|-----------|----------|---------|
| `url` | yes | The manager's base URL |
| `api_token` | yes | An API token with write access to threat intelligence rules |
| `source_id` | yes | The threat intelligence source the rules belong to |
| `ssl` | no | Verify TLS |

The tenant check: `opentide doctor --live` reaches the manager with the token. `validate query --live` stays `supported: false`.

### 9. Deploy lifecycle

The status strategies are unchanged from 1.11:

| Status strategy | Sigma | YARA |
|-----------------|-------|------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | Create or update by `metadata.uuid` | Create or update ([RFC 0042](https://github.com/opentidehq/specifications/pull/238)) |
| `DISABLEMENT` | `enabled: false`, `global_state: disabled` | Created or updated with the `action` mapping |
| `DELETION` | `DELETE` by `metadata.uuid`; a `404` with a string `detail` is `skipped` | `DELETE` ([RFC 0042](https://github.com/opentidehq/specifications/pull/238)) |
| `INERT` | not deployed | not deployed |

What changes is before any call: a block that fails one of the four new codes, or `sigma_duplicate_key`, fails at compile with its code and its field, and deploy sends nothing for it. The plan and the dry run show the same failure; `--json` reports it in the rule's errors with the code. The advisory `harfanglab_block_not_stable` never stops a deploy: it is listed in `opentide validate --json`'s `warnings` and in `opentide lint`. Retries, rate limits and `--prune` are unchanged. HarfangLab's own promotion of a testing rule to stable (F8) is a drift question, outside this RFC.

```mermaid
sequenceDiagram
    participant D as opentide deploy
    participant H as HarfangLab
    D->>D: compile (group, duplicate key, name length, os, score)
    alt refused
        D-->>D: rule fails with its code, nothing sent
    else compiled
        D->>H: PUT SigmaRule/{uuid}/
        H-->>D: 200, or 404
        D->>H: POST SigmaRule/ with id (after a 404)
    end
```

### 10. Pull-request staging

Unchanged from 1.11 ([RFC 0041](0041-pull-request-staging.md), [the spec's section](../specs/platforms/harfanglab-1.0.md#pull-request-staging)). A Sigma rule is addressed by `metadata.uuid`, so a pull or merge request run needs no marker and no listing call; it records the derived address in the inflight id record, and `opentide deploy retire-staging` deletes a closed change's rule (`DELETE <endpoint><uuid>/`) after the ownership check on the tenant's `source_id`. A YARA file's id comes from the create answer under [RFC 0042](https://github.com/opentidehq/specifications/pull/238), which states its record and retire. None of the block fields this RFC adds changes an address.

### 11. Query validation

| Check | 1.12 |
|-------|------|
| `opentide validate` (offline) | The assembled document under the `harfanglab` dialect, now with groups, `service`, `null`, number lists, the prefixes, and `sigma_comparison_decimal`; the decomposed YARA rule with its new meta and without `strings` |
| `opentide validate query` | unchanged: `.sigma`, `.yml`, `.yaml` under the dialect; `.yar`, `.yara` under the profile |
| `--live` | `supported: false`, unchanged |
| `opentide query` | not available for HarfangLab, unchanged |

### 12. Fixtures

| Fixture | Proves |
|---------|--------|
| [fixtures/platforms/harfanglab-sigma-groups.yaml](../fixtures/platforms/harfanglab-sigma-groups.yaml) | The complete Sigma block: groups, `service` without `category`, a number list, `null`, an `event_data.` field |
| [fixtures/platforms/harfanglab-yara-multi-os.yaml](../fixtures/platforms/harfanglab-yara-multi-os.yaml) | The complete YARA block: two OS, an integer score, no `strings` |
| [fixtures/invalid/rule-harfanglab-sigma-name-length.yaml](../fixtures/invalid/rule-harfanglab-sigma-name-length.yaml) | `harfanglab_sigma_name` |
| [fixtures/invalid/rule-harfanglab-sigma-group-mixed.yaml](../fixtures/invalid/rule-harfanglab-sigma-group-mixed.yaml) | `harfanglab_sigma_group_mixed` |
| [fixtures/invalid/rule-harfanglab-yara-os-duplicate.yaml](../fixtures/invalid/rule-harfanglab-yara-os-duplicate.yaml) | `harfanglab_yara_os` |
| [fixtures/invalid/rule-harfanglab-yara-score-range.yaml](../fixtures/invalid/rule-harfanglab-yara-score-range.yaml) | `harfanglab_yara_score` |

`python3 scripts/validate.py` checks every fixture with `scripts/object_fixtures.py`: the valid ones pass, each invalid one reports its code. `scripts/test_language_yara.py` holds the spec's constraint table.

### 13. Upgrade

Additive: an existing block needs nothing, and there is no tooling to run. One exception: a Sigma rule whose `name` is over 100 characters now fails `harfanglab_sigma_name`. It never deployed (the tenant answered 500); shorten the name. A rule that blocks or quarantines without `maturity: Stable` now warns; set `maturity: Stable` to block, or `action: Alert` to say what HarfangLab does.

### Implementation notes

| Work | Repository | Issue or pull request |
|------|------------|-----------------------|
| `harfanglab_sigma_name` | opentide | [#4219](https://github.com/opentidehq/opentide/issues/4219), [#4239](https://github.com/opentidehq/opentide/pull/4239) |
| `null` and number lists; `sigma_comparison_decimal` in the Sigma engine | opentide | [#4220](https://github.com/opentidehq/opentide/issues/4220), [#4279](https://github.com/opentidehq/opentide/pull/4279) |
| `harfanglab_block_not_stable` | opentide | [#4215](https://github.com/opentidehq/opentide/issues/4215), [#4291](https://github.com/opentidehq/opentide/pull/4291) |
| `logsource.service`, the prefixes | opentide (schema, Sigma catalogue) | [#4205](https://github.com/opentidehq/opentide/issues/4205) |
| OS list, integer score, optional `strings` | opentide | [#4222](https://github.com/opentidehq/opentide/issues/4222) |
| `group`, the proved grouping function, deploy refusing a duplicate key | opentide | [#4204](https://github.com/opentidehq/opentide/issues/4204) |
| The platform skill and `coverage.json` | opentidehq/skills | a companion pull request |

## Drawbacks

- A group has a name the deployed document drops: two blocks that differ only in group names deploy the same rule. The names are there for authors and diagnostics.
- Four of eight documented services pass silently, the other four warn, so an author using one of those sees a warning that is about opentide's knowledge, not the rule.
- `meta.os` takes two shapes, as `value` already does.

### Risks of the vendor surface

- HarfangLab publishes no Sigma parser, so every Sigma fact here is its documentation, its stock rules, or one tenant. A later HarfangLab release can change any of them; the warnings, not errors, for the catalogue keep a change from blocking a deploy.
- The 100-character limit is observed, not documented. If HarfangLab raises it, the check refuses names the tenant would take; the spec moves with the next observation.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| A raw Sigma form, `sigma.document`, deployed verbatim like `yara.signature` ([#4204](https://github.com/opentidehq/opentide/issues/4204)'s other proposal) | Loses the block's field-level diagnostics and the per-field editor support; may still come later as an escape hatch |
| A nested `selections[].maps: [[...]]` | Two shapes per selection for the editor, the assembly, and diagnostic positions; breaks the flat list every tool keys on |
| Ungrouped entries as a group of their own, or added to every group | Guesses a meaning the author did not write |
| `service` as a free string, never checked | A typo would deploy a rule that matches nothing, silently |
| Inventing the four untranscribed service spellings | Not a fact the sources give |
| `Critical` → 100 | Changes the score of every deployed YARA rule; left for a later decision |
| `harfanglab_block_not_stable` as an error | A rule deployed as testing on purpose is valid |

## Unresolved questions

1. **The four other services.** The 6.3 documentation lists eight services; four spellings are not transcribed. Meanwhile any other value is the warning `sigma_unknown_logsource`.
2. **`event_data.` and `user_data.` outside Windows.** They are Windows event log members. Meanwhile they are accepted under every product.
3. **A comma-joined meta `os`.** Whether HarfangLab reads `os = "Windows,Linux"` as two systems is not confirmed against its stock files. Meanwhile deploy writes it so.
4. **The default scores.** Stock files use 100 for critical; the table keeps 90. Meanwhile an author writes 100 to get it.
5. **Fields under a service with no category.** No pair applies. Meanwhile fields are not checked.
6. **Request goldens.** HarfangLab has none here; [§7](#7-request) is built by hand. Meanwhile the opentide compile tests hold the body.

## Test plan

With a HarfangLab 6.3.25 (or later) tenant, an API token with write access to threat intelligence rules, and a scratch source:

1. Deploy the [complete Sigma block](#2-complete-block) and read it back: the rule is created, and its `content` holds `account` as a list of two maps (F1), `service: security` (F2), `null` and the number list (F6). Trigger a 4625 logon by an anonymous session and see one alert.
2. For each of the eight documented services, deploy a rule with that `service` and no `category`, and note which the tenant takes; transcribe the four missing spellings (question 1).
3. Deploy a rule named with 100 characters (taken) and 101 (refused today with a 500; refused by `validate` under 1.12) (F4).
4. Deploy `value: 1.5` with `gt`: refused by the tenant, and by `validate` under 1.12 (F5).
5. Deploy the [complete YARA block](#2-complete-block): see whether a Linux host scans with it, and whether the console shows both systems (question 3); deploy a score of 100 and see it in the console (question 4).
6. Deploy `action: Alert & Block` with `maturity: Testing` and trigger it: the agent alerts and does not block (F8); with `maturity: Stable`, it blocks.
7. Delete each rule with `DELETION`, and close an unmerged pull request that deployed one to a staging tenant: `retire-staging` deletes it.

The findings, dates and tenant version go into a revision of this RFC.

## References

- [specs/platforms/harfanglab-1.0.md](../specs/platforms/harfanglab-1.0.md) 1.12
- [RFC 0036](0036-sigma-language.md), [RFC 0015](0015-yara-language.md), [RFC 0041](0041-pull-request-staging.md), [RFC 0042](https://github.com/opentidehq/specifications/pull/238), [RFC 0027](0027-datadog-live-tenant-corrections.md), [RFC 0028](0028-sysdig-live-tenant-corrections.md)
- [specifications#68](https://github.com/opentidehq/specifications/issues/68), [specifications#239](https://github.com/opentidehq/specifications/pull/239)
- opentide epic [#4227](https://github.com/opentidehq/opentide/issues/4227) and issues [#4204](https://github.com/opentidehq/opentide/issues/4204), [#4205](https://github.com/opentidehq/opentide/issues/4205), [#4215](https://github.com/opentidehq/opentide/issues/4215), [#4219](https://github.com/opentidehq/opentide/issues/4219), [#4220](https://github.com/opentidehq/opentide/issues/4220), [#4222](https://github.com/opentidehq/opentide/issues/4222)
- [Sigma specification 2.1.0](https://github.com/SigmaHQ/sigma-specification)
- opentidehq/coretide `Framework/Meta Schemas/Sub Schemas/MDR Systems Deployment/HarfangLab.yaml` at `dd66cb3`
