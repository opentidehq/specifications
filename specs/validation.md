---
spec: validation
version: "1.63"
schema_id: null
status: normative
supersedes: null
---

# Validation

## Summary

opentide validates detection content through a structured pipeline: ID uniqueness, UUID format, Pydantic schema validation, vocabulary conformance, deprecated field warnings, and cross-object reference checks. Optional checks include CVE scanning and per-platform query validation.

## Requirements

- `opentide validate` MUST run default checks: `id-uniqueness`, `uuid-format`, `schema`.
- Schema validation MUST load each object via `metadata.schema` and validate against the registered Pydantic model.
- Vocabulary validation MUST walk metaschema `tide.vocab` annotations for each object type.
- UUID values MUST be UUID version 4, written `8-4-4-4-12`, except a rule's `metadata.uuid`, which MUST be a UUID of a version from 1 to 8 and never the nil or the max UUID ([metadata](metadata.md)). A signal's or requirement's `uuid` and `reuse` stay UUIDv4.
- Object UUIDs MUST be unique across the workspace registry.
- Cross-object references MUST resolve to existing objects when checked.
- Threat `chaining` relationships MUST reference valid targets when checked.
- A threat `chaining` relation MUST be a relation of the `chaining_relations` contract the document's schema pins, written `<stage>::<relation>` (`sequence::precedes`); an implementation MAY accept the bare relation as a shorthand ([threat-1.1](objects/threat-1.1.md)). An unknown relation is `chaining_relation_unknown`.
- A relation that a pinned contract still holds but a later contract replaces is deprecated, and validation reports it as a warning that names the replacement. `preceeds` (and `sequence::preceeds`) on a `threat::1.0` document is the one case: valid by the pin, with a warning naming `sequence::precedes`. On a `threat::1.1` document it is outside the pinned contract (`chaining_relations::2.0`) and is reported with the same replacement named ([threat-1.0](objects/threat-1.0.md), [threat-1.1](objects/threat-1.1.md)).
- Query validation MUST only be offered for platforms in the query-validation allowlist (see [platforms/index.md](platforms/index.md)).
- Platforms without query validators MUST return `supported: false` — not fake success.
- The schema check MUST report `external_id_in_rule` for `rule_id`, `rule_id_bundle`, or `rule_id::<tenant>` at the root of any platform block and MUST suppress the redundant generic unknown-key diagnostic for that same field.
- Full-workspace validation MUST validate every deployment-state shard under `.opentide/states/deployment/`, including orphan shards whose `object_uuid` is not in the registry. A missing shard is not an error.

## Definition

### Check types (`ValidateCheck`)

| Check | Identifier | Default | Description |
|-------|------------|---------|-------------|
| ID uniqueness | `id-uniqueness` | yes | No UUID used twice among objects' `metadata.uuid` and objective definitions' `uuid` (`signals` on `objective::1.x`, `requirements` on `objective::2.0`), compared without regard to ASCII case and never trimmed |
| UUID format | `uuid-format` | yes | Every UUID must be a valid UUIDv4, except a rule's `metadata.uuid`: a UUID of version 1 to 8, not nil or max (`invalid_uuid`) |
| Schema | `schema` | yes | Pydantic model validation + vocab + cross-ref |
| CVE | `cve` | no | CVE reference integrity (optional flag) |
| Sharing config | `sharing-config` | no | `sharing.toml` integration blocks: required keys, unique names, known keys, `max_tlp`, `object_types`, and `organisation_uuid`. On for `opentide share push`. |

### Schema check sub-steps

When `schema` is enabled, for each in-scope object the implementation MUST, in order:

1. **Load and model-validate** — resolve the object's `metadata.schema` and validate it against the registered model.
2. **Vocabulary** — check controlled-vocabulary fields against the indexed metaschema vocabulary annotations.
3. **Deprecation** — flag deprecated fields as warnings.
4. **References** — resolve `references` links to existing objects.
5. **Chaining** — resolve chaining relationships (threat vectors only).

The model-validation step reports a legacy external-id key as `external_id_in_rule` rather than as an unknown key ([platforms/index.md](platforms/index.md#external-rule-ids)). The key is checked at the root of every platform block only; a key of the same name nested inside `alert`, `query`, `exclusions`, or another field is not a legacy key.

Steps 4 and 5 resolve cross-object links against the full workspace index, in every scope; they run whenever the `schema` check runs.

### Validation scope

| Mode | Behavior |
|------|----------|
| `full` | All objects in the workspace index |
| `narrow` | Filter by `--file`, `--uuid`, and/or `--type` |

When `--file`, `--uuid`, or `--type` filters match no objects, validation MUST emit a `scope_no_match` error rather than silently passing — a filter that selects nothing is treated as a mistake, not a success. With several `--file` targets, validation MUST fail when any one of them matches no object, even if the others do. The production write-back relies on this to commit only rule files that were actually validated ([deployment-state.md](deployment-state.md#continuous-integration)).

### Deployment state

In `full` scope, validation MUST read every `*.json` file under `.opentide/states/deployment/` and report the [deployment-state](deployment-state.md#diagnostics) codes: `deployment_state_shape`, `deployment_state_platform`, and `deployment_state_uuid_mismatch` (including two files that canonicalise to one uuid). Orphan shards are validated like any other. A rule with no shard is not an error. `narrow` scope MAY check only the shards of the selected rules plus any shard file passed directly. It MUST also read every `*.json` file under `.opentide/states/sysdig-falco/` against `sysdig.falco.state::1.0` ([deployment-state](deployment-state.md#sysdig-falco-definitions-state)), and report `deployment_state_shape` for one that breaks it. Likewise every `*.json` file under `.opentide/states/splunk-macros/` against `splunk.macros.state::1.0` ([deployment-state](deployment-state.md#splunk-search-macros-state)).

| Code | Severity | When |
|------|----------|------|
| `external_id_in_rule` | error | A legacy external-id key at the root of a platform block |
| `deployment_state_shape` | error | A shard is unreadable or violates `deployment.state::1.0` |
| `deployment_state_platform` | error | A shard names a platform that is not state-backed |
| `deployment_state_uuid_mismatch` | error | A shard's filename and `object_uuid` disagree or are not lowercase canonical |

### Splunk search macros

When `platforms/splunk.toml` holds `[[macros]]` ([splunk-macros-1.0](platforms/splunk-macros-1.0.md)), validation MUST check them in either scope. `splunk_macro_config`, `splunk_macro_tenant`, `splunk_macro_name`, `splunk_macro_args`, `splunk_macro_duplicate`, `splunk_macro_cycle` and `splunk_macro_definition` are configuration errors, reported at the file, the entry's index and the key, with their TOML fixtures under `fixtures/platforms/splunk-macros/`. A configuration error sets `VALIDATION_ERROR_RAISED` whether or not a rule is selected.

A Splunk rule's query is then checked against its tenants' macros: each backtick call is resolved (the file, then the tenant's committed snapshot under `.opentide/catalogs/splunk/<tenant>/`, then the engine's catalogue only when there is no snapshot) and expanded before the SPL engine parses it. The codes are `splunk_macro_call`, `splunk_macro_unknown` (an error with a snapshot, a warning without), `splunk_macro_arity` (a warning when only the catalogue knows the name), `splunk_macro_not_deployed`, `splunk_macro_not_visible`, `splunk_macro_depth`, `splunk_macro_expansion`, and `splunk_macro_cycle`, each reported at the call in the rule ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#resolution)). With a snapshot, offline validation also reports `splunk_macro_name_taken`. The deploy and sync codes of that spec are not validation's.

### Splunk 2.0 blocks

A `platform::splunk::2.0` block is checked with the [constraint codes](platforms/splunk-2.0.md#constraints) of its spec, all errors, on the block as each tenant receives it. A block's `schema` selects the model ([versioning](versioning.md#platform-block-revisions)); on `splunk`, an identifier that is neither revision is an error.

The `[actions.<name>]` tables of `platforms/splunk.toml` MUST be checked in either scope: `splunk_action_config` and `splunk_action_redefined` are configuration errors, reported at the file and the table, and set `VALIDATION_ERROR_RAISED` whether or not a rule is selected.

`splunk_rule_lookup_failed` and `splunk_identity_conflict` are deploy's, not validation's ([splunk-2.0](platforms/splunk-2.0.md#finding-the-saved-search)).

### Signal bindings

`objective::1.1` signal bindings ([objective-1.1](objects/objective-1.1.md), [RFC 0011](../rfcs/0011-signal-reuse.md#validation-codes)) and the signal library are checked with these codes, all errors. "Step" is the [schema check sub-step](#schema-check-sub-steps). A binding entry of `objective.signals` gets at most one code: the first that applies, in the order of the table from `binding_requires_1_1` down to `signal_tlp`. An unknown key on a binding is the model's unknown-key error in the place of `signal_entry_mixed`. `invalid_uuid` comes from the `uuid-format` check and is not reported on the `reuse` value of an entry with an earlier code; `--check` changes which codes are reported, never which code an entry gets. A definition's codes are independent of each other. The library is the first occurrence of each definition UUID.

| Code | Check, step | When | Path |
|------|-------------|------|------|
| `binding_requires_1_1` | schema, 1 | an entry has a `reuse` key on `objective::1.0`; the entry's missing-field errors are not reported | `objective.signals[i].reuse` |
| `signal_entry_mixed` | schema, 1 | on `objective::1.1`, `reuse` together with any definition field, or an entry with neither | `objective.signals[i]` |
| `invalid_uuid` | uuid-format | the `reuse` value is not a UUIDv4; on `objective::1.1`, a definition's `uuid` that is not | `objective.signals[i].reuse`, `objective.signals[i].uuid` |
| `invalid_ref` | schema, 4 | the `reuse` value is not a signal definition in the library; on `objective::1.1`, a definition's `parent` that is not one | `objective.signals[i].reuse`, `objective.signals[i].parent` |
| `self_signal` | schema, 4 | the binding names the `uuid` of a definition entry of the same objective | `objective.signals[i].reuse` |
| `duplicate_signal` | schema, 4 | an earlier binding of the objective already named the UUID and resolved | `objective.signals[i].reuse` |
| `signal_tlp` | schema, 4 | the objective's `metadata.tlp` is less restrictive than the owning objective's (`clear` < `green` < `amber` < `amber+strict` < `red`) | `objective.signals[i].reuse` |
| `duplicate_id` | id-uniqueness | an identifier (an object's `metadata.uuid`, a signal definition's `uuid`) was already used earlier in index order: families `threat`, `objective`, `rule`, then paths in byte order, then `metadata.uuid` before definitions in list order | `objective.signals[i].uuid`, `metadata.uuid` |

Bindings resolve against the full workspace index in every scope, and their codes are reported on the binding objective. Every UUID comparison ignores case, ASCII letters only, and never trims: a UUID with blanks around it (a quoted scalar) names nothing. The same holds for every reference (`detection_model`, `objective.threats[]`, `threat.chaining[].vector`) and for `id-uniqueness`. Paths count list positions from 0; `--json` gives them as `field_path` arrays. [fixtures/cross-object/signal-reuse/](../fixtures/cross-object/signal-reuse/) holds two workspaces with the expected diagnostics.

### Requirement bindings (`objective::2.0`)

[`objective::2.0`](objects/objective-2.0.md) is a draft, and these codes may still change with it. It has the checks of [signal bindings](#signal-bindings) under its own names. The conditions, the check, the step, the order and the one-code rule are the same, on `objective.requirements` in the place of `objective.signals`. `binding_requires_1_1` cannot occur.

| Code | On `objective::1.1` | Path |
|------|---------------------|------|
| `requirement_entry_mixed` | `signal_entry_mixed` | `objective.requirements[i]` |
| `invalid_uuid` | the same | `objective.requirements[i].reuse`, `objective.requirements[i].uuid` |
| `invalid_ref` | the same | `objective.requirements[i].reuse`, `objective.requirements[i].parent` |
| `self_requirement` | `self_signal` | `objective.requirements[i].reuse` |
| `duplicate_requirement` | `duplicate_signal` | `objective.requirements[i].reuse` |
| `requirement_tlp` | `signal_tlp` | `objective.requirements[i].reuse` |
| `duplicate_id` | the same | `objective.requirements[i].uuid`, `metadata.uuid` |

One library holds the definitions of every revision, so a binding resolves whatever revision its owner is on. A code and a path follow the revision of the document they are reported on.

### Rule document shape (`rule::2.0`)

[rule-2.0](objects/rule-2.0.md#validation-codes) defines these codes, with their exact conditions and paths. They are reported by the `schema` check. The last three rows need the workspace index or the configuration, and read the full index in every scope.

| Code | Severity | What it finds |
|------|----------|---------------|
| `rule_legacy_key` | error | a `rule::1.x` key on a `rule::2.0` document: `configurations`, `platforms` and the other old root keys, or `contributors` on a block |
| `rule_body_requires_2_0` | error | a `rule` block on a `rule::1.x` document |
| `rule_platform_unknown` | error | a name that is no platform, in `rule.detection`, a `platforms` list or a search |
| `rule_block_schema` | error | a block's `schema` that is not a canonical identifier of its platform |
| `invalid_uuid`, `rule_requirement_duplicate` | error | an entry of `rule.requirements` that is no UUID, or is listed twice |
| `false_positive_duplicate`, `blind_spot_duplicate` | error | a repeated `name` in `rule.fidelity` |
| `empty_analysis`, `empty_analysis_step`, `empty_verdicts` | error | a part of `rule.analysis` that says nothing |
| `analysis_question_duplicate`, `search_name_duplicate` | error | a repeated question, or a repeated name of a search |
| `unknown_false_positive` | error | a step that names no false positive of the rule |
| `search_language` | error | a `language` missing on `elastic`, or set where the platform has one language |
| `search_not_runnable` | warning | a search on a platform with no search language |
| `search_parameter_name`, `search_parameter_undeclared`, `search_placeholder_position` | error | a parameter or a placeholder that cannot be replaced safely |
| `search_parameter_unused` | warning | a parameter no placeholder uses |
| `search_window` | error | a `window` that is not a time range |
| `invalid_ref` | error | needs the workspace: an entry of `rule.requirements` or `covered_by` that names nothing it may name |
| `requirement_covered_by_objective` | info | needs the workspace: a requirement listed beside an objective that holds it |
| `search_platform_not_enabled` | warning | needs the configuration: a search on a platform the workspace has not enabled |

A document has one shape: `rule_legacy_key` replaces the unknown-key error of the same key, and the content under a legacy key is not checked. The payload codes of the platform specs apply unchanged, at `rule.detection.<platform>` paths. In the release that registers `rule::2.0`, `rule_revision_superseded` (info, off in CI output) MAY tell that a `rule::1.x` file has a newer revision ([versioning](versioning.md#superseded-and-deprecated)). `rule::1.0` and `rule::1.1` get no deprecation warning.

### Drift policy

When a `drift.toml` exists in any configuration layer, validation MUST check it, in either scope, against [drift](drift.md#the-drift-policy): each layer's file on its own. Every fault is `drift_policy_invalid`, severity `error`, at the file, line and column [drift](drift.md#the-drift-policy) names; a file that does not read is this code, not a generic configuration error. `opentide drift` and `opentide drift fix` refuse to run on such a policy (exit 2).

### Backtest budgets

When `.opentide/configurations/backtest.toml` exists, validation MUST check it, in either scope, against [backtest](backtest.md#validation) and report its codes. `opentide backtest` refuses to run on a file with an `error`-level code (exit 2). `backtest_exception_too_long` and `backtest_exception_expired` compare `expires` with the current UTC date, not a commit date.

| Code | Severity | When |
|------|----------|------|
| `backtest_unknown_key` | error | A key `backtest.toml` does not have |
| `backtest_invalid_value` | error | A file that is not valid TOML, or a value of the wrong type or out of range (a non-canonical rule UUID, a blank `name`, `reason` or `owner`) |
| `backtest_unknown_selector` | error | A condition names a platform, tenant, status or severity that does not exist |
| `backtest_missing_key` | error | An override without `name` or `conditions`, or an exception without `name` or `rule` |
| `backtest_empty_conditions` | error | An override whose `conditions` is empty or has an empty list, or that sets no budget key |
| `backtest_duplicate_name` | error | Two overrides, or two exceptions, share a `name` |
| `backtest_peak_below_mean` | error | A resolved budget has `daily_peak < daily_mean` |
| `backtest_exception_incomplete` | error | An exception without `reason`, `owner`, `expires` or a budget key |
| `backtest_exception_too_long` | error | `expires` is more than `max_exception_days` after today |
| `backtest_exception_overlap` | error | Two exceptions for one rule both list a tenant, or both have no `tenants` |
| `backtest_exception_expired` | warning | `expires` is before today; the exception no longer applies |
| `backtest_exception_stale` | warning | An exception names a rule absent from the catalogue or a tenant the rule does not deploy to; it applies to nothing |

### Exclusions

Validation MUST check every rule's `exclusions` and `.opentide/configurations/exclusions.toml` against [exclusions](exclusions.md), in either scope, and compile each block once per distinct set of applicable entries, on the current UTC date. The language server reports the same codes. An `error` also fails the rule on that tenant at deploy. Each code has a case of its name under [fixtures/exclusions/cases/](../fixtures/exclusions/cases/).

| Code | Severity | When |
|------|----------|------|
| `exclusion_invalid` | error | A missing or unknown key; a bad `name`; a condition with no operator, or two; an empty list or string; a value of the wrong type; a network with host bits or a `/0`; `match` and `raw` both or neither; `let` without `raw`; `raw`, `let` or `tenants` in an entry of the file; an unknown platform; a bad `[settings]`; the form before 1.0 (`query`, `tenant`), with its rewrite |
| `exclusion_duplicate` | error | A `name` twice in one home, or in both for one rule and platform; a selection or exception of the rule under the prefix opentide reserves |
| `exclusion_targets` | error | An entry of the file with neither `rules` nor `flags` |
| `exclusion_unknown_tenant` | error | A tenant the platform, or no platform of `match`, has |
| `exclusion_unsupported` | error | An applicable entry on a platform, or a kind of rule, that takes none: `bitdefender`, HarfangLab `yara`, Elastic `machine_learning` |
| `exclusion_adds_alerts` | error | An applicable entry on a rule whose form does not show that removing an event or a row can only remove alerts: one that alerts on something missing, too few or new, on a statistic that can rise, or on a condition opentide cannot judge ([the table](exclusions.md#what-an-exclusion-reaches), and [what the message says](exclusions.md#what-the-finding-says)) |
| `exclusion_operator_unsupported` | error | An operator, a value or `raw` that the platform cannot compile, or not without case |
| `exclusion_field` | error | A `field` that is not a field name of the language; in YARA-L, one with no event variable of `events`, or two variables in one entry |
| `exclusion_not_a_filter` | error | A `raw` that does more than remove rows, or is not of the language's form |
| `exclusion_let` | error | A `let` bound twice to different values, declared by the query, or not a scalar |
| `exclusion_query` | error | The compiled query, or body part, fails the platform's offline check, and the base does not |
| `exclusion_missing_expiry` | error | No `expires` on a rule exclusion with `tenants`, or on an entry of the file |
| `exclusion_lifetime` | error | An entry added or changed whose `expires` is beyond `max_lifetime` ([exclusions](exclusions.md#expiry)); a warning when there is no base to compare with |
| `exclusion_field_unknown` | warning | A field the platform's catalogue does not have. A warning on every platform: tenants add fields. Where the language's own check makes it an error (Falco), that is `exclusion_query` |
| `exclusion_unused` | warning | An entry of the file that targets no block |
| `exclusion_expiring` | warning | `expires` is within `warn_before` |
| `exclusion_expired` | warning | `expires` is past: deploy no longer applies the entry. Never an error, `--strict` included |

`--strict` MUST NOT turn `exclusion_expiring` or `exclusion_expired` into a failure: the date moved, not the change under review.

### Lints

A lint is a finding about a valid object, so it never sets `VALIDATION_ERROR_RAISED`. [linting](linting.md) says how lints get their level, how a team sets it and how one finding is allowed. Their codes are in [lints/catalogue.toml](../lints/catalogue.toml), and [evasion](evasion.md) defines the ones about ways around a rule. `opentide lint` reports them under the check that the catalogue names, and `validate`, the language server and the MCP server give a finding the same level.

A fault in `lint.toml` is a configuration error with one of the [`lint_*` codes](linting.md#validation). It stops the command before any object is read. `lint_code_without_effect` is a warning and stops nothing.

`--strict` fails on an `error` or a `warning`. It MUST NOT fail on `advisory` or `info`.

### Platform advisories

A platform spec MAY list advisories: conditions that validation SHOULD report as a warning, or as information where the table says `info`, without rejecting the rule. Each has a stable code, and the CLI and editors MUST report a finding under that code. Codes are unique across platform specs: a later spec MUST NOT reuse a code for a different condition, and picks a new one instead. An advisory never sets `VALIDATION_ERROR_RAISED`. An advisory is not the level `advisory`: it is a lint, and a team can move its level like any other. The [page](linting.md#pages) of a lint that replaces an advisory names it, and the advisory stays while the platform's language does not lower.

| Code | Severity | When |
|------|----------|------|
| `lookback_zero` | warning | Elastic: `scheduling.lookback` is zero |
| `lookback_long` | warning | Elastic: `scheduling.lookback` exceeds `1h` |
| `threshold_lookback` | warning | Elastic: a `threshold` rule's `lookback` exceeds its `interval` |
| `esql_metadata_id` | warning | Elastic: a non-aggregating ES\|QL query (no `STATS` step) lacks `METADATA _id` |
| `eql_maxspan_window` | warning | Elastic: an EQL `maxspan` exceeds `interval` + `lookback` |
| `eql_maxspan_lookback` | warning | Elastic: an EQL `maxspan` exceeds `lookback` but not `interval` + `lookback` |
| `risk_band` | warning | Elastic: an explicit risk score is outside its severity's band |
| `technique_not_enterprise` | warning | Elastic: the rule names a technique that is not Enterprise ATT&CK, which deploy skips |
| `sysdig_list_self_reference` | warning | Sysdig: a block list names itself, which Falco keeps as a literal value |
| `bitdefender_registry_full_hive` | warning | Bitdefender: a `Registry.Key` value starts with a full hive name, so the rule never triggers |
| `bitdefender_contains_no_wildcard` | warning | Bitdefender: a `contains` value has neither `*` nor `?` |
| `bitdefender_severity_collapsed` | warning | Bitdefender: `Critical` or `Informational` severity sent as GravityZone `High` or `Low` |
| `graylog_overlapping_window` | warning | Graylog: a filter's `schedule.window` is longer than `schedule.every`, so each message alerts once per overlapping run |
| `graylog_all_streams` | warning | Graylog: no streams or stream categories on the block or the tenant |
| `graylog_title_duplicate` | warning | Graylog: two enabled blocks resolve to one event definition title |
| `exabeam_outcome_silent` | warning | Exabeam: `outcome: none` and no `email`, so the rule only writes a `rule-trigger` event |
| `exabeam_correlation_window` | warning | Exabeam: two or more sequences, and `correlation.within` is not more than the time the ordered sequences need (the sum of their windows plus one minute per sequence after the first) |
| `google_secops_risk_score_missing` | warning | Google SecOps: `outcome` assigns no `$risk_score`, so every detection gets the instance's default score |
| `google_secops_rule_id_literal` | warning | Google SecOps: `events` or `condition` compares `detection.detection.rule_id` with a literal `ru_…` id, which differs per tenant |
| `google_secops_live_frequency_unavailable` | warning | Google SecOps: `run_frequency: LIVE` on a rule with two or more event variables, which deploy refuses (`LIVE` is for single-event rules) |
| `datadog_condition_mixed` | warning | Datadog: one group of a case's condition (between parentheses, or either side of `THEN`) joins comparisons with both `&&` and `\|\|`, whose precedence Datadog does not document |
| `datadog_message_template` | warning | Datadog: `message` holds a conditional or helper template tag that Datadog's template-variable list does not name |
| `harfanglab_yara_context` | warning | HarfangLab: a YARA rule's meta `context` is not a comma-joined list of `file`, `memory`, `process`, `thread`, `file.pe`, `file.elf`, `file.macho`, `file.pdf` |
| `harfanglab_unknown_setting` | warning | HarfangLab: `action`, `maturity` or `confidence` is none of its words, so another one deploys: `Alert`, `Experimental` or `Moderate` |
| `harfanglab_block_not_stable` | warning | HarfangLab: `action` blocks or quarantines and `maturity` is not `Stable`, so the rule only alerts |
| `harfanglab_rule_name_duplicate` | warning | HarfangLab: two rules whose HarfangLab blocks are of the same kind have the same `name`; computed over the workspace index, reported on the later rule in index order |
| `harfanglab_source_id_deprecated` | warning | HarfangLab: a tenant's `[tenants.setup]` sets the deprecated `source_id`, one id for both kinds, instead of `sigma_source_id` and `yara_source_id` |
| `microsoft_defender_no_entities` | warning | Microsoft Defender: the block maps no entity |
| `microsoft_defender_impacted_asset_identifier` | warning | Microsoft Defender: a `hosts` or `accounts` mapping sets no strong identifier of its device or user |
| `splunk_frequency_uneven` | warning | Splunk 1.0: `frequency` is not a step that divides its hour or day, or is more than one day, so the runs are not `frequency` apart |
| `splunk_real_time_bounds` | warning | Splunk 1.0: a `Real Time` rule sets an `earliest` or a `latest` that does not start with `rt`, so it never runs |
| `splunk_all_time` | warning | Splunk 2.0: `schedule` without `earliest`: every run searches all time |
| `splunk_coverage_gap` | warning | Splunk 2.0: The searched window (the index time window, when the block has one) is shorter than the time between runs, so events between runs are never searched. Computed only for relative times and a cron with one period |
| `splunk_coverage_overlap` | info | Splunk 2.0: The window is more than twice that time and there is no `throttle` |
| `splunk_latest_now` | info | Splunk 2.0: `latest` is empty or `now`, so late events are missed |
| `splunk_window_unsnapped` | info | Splunk 2.0: A relative time without `@` |
| `splunk_schedule_hotspot` | warning | Splunk 2.0: More than ten rules start on one tenant in one minute |
| `splunk_throttle_field_not_output` | warning | Splunk 2.0: A `throttle.fields` entry the query is known not to output: all results share one throttle, so only the first alert of the period goes out |
| `splunk_token_field_not_output` | warning | Splunk 2.0: A `$result.<field>$` token of an action parameter names a field the query is known not to output |
| `splunk_trigger_always` | warning | Splunk 2.0: `when: always` with `mode: once` and an action: it runs on every run, results or not |
| `splunk_condition_not_filter` | warning | Splunk 2.0: `when: custom` with `mode: each_result`: results that do not meet `condition` get the actions too |
| `splunk_count_after_transform` | warning | Splunk 2.0: `number of hosts` or `number of sources` after a command that makes a table: the count is 0 |
| `splunk_token_empty` | warning | Splunk 2.0: A `$token$` Splunk does not know in a parameter of an action other than `notable` and `risk`, such as `$dest$` for `$result.dest$`: it becomes an empty text |
| `splunk_token_first_result` | info | Splunk 2.0: A `$result.<field>$` token with `mode: once`: it shows the first result only |
| `splunk_email_text_unused` | warning | Splunk 2.0: An alert text (`subject.alert`, `message.alert`) of a mail Splunk sends as a report, or a report text of one it sends as an alert |
| `splunk_entity_scored_twice` | warning | Splunk 2.0: One field is the entity of `notable._entities` and a risk object of `risk._risk` |
| `splunk_app_not_shared` | warning | Splunk 2.0: `opentide doctor --live`: a tenant with `enterprise_security = true` whose `app` does not share its saved searches with every app, so Enterprise Security may not list them |
| `splunk_search_orphaned` | warning | Splunk 2.0: Deploy and drift: the account that owns the saved search no longer exists, so Splunk does not run it |
| `splunk_realtime` | info | Splunk 2.0: `realtime` holds a search slot |
| `splunk_action_deprecated` | warning | Splunk 2.0: `script` |
| `splunk_es_no_output` | warning | Splunk 2.0: `enterprise_security` with neither `notable` nor `risk` |
| `splunk_annotations_differ` | info | Splunk 2.0: `annotations.mitre_attack` differs from the rule's techniques |
| `splunk_tenant_setting_ignored` | warning | Splunk 2.0: A 2.0 rule reaches a tenant that sets a 1.0-only setup key, or that a modifier without `conditions.schema` would have edited |
| `splunk_param_unavailable` | warning | Splunk 2.0: A parameter newer than the tenant's Splunk was not sent |
| `splunk_tenant_default_differs` | warning | Splunk 2.0: `opentide doctor --live`: the tenant's `saved/searches/_new` differs from an [owned setting](platforms/splunk-2.0.md#owned-settings)'s default. Deploy still sends the default of this spec |
| `splunk_action_not_installed` | warning | Splunk 2.0: `validate --live`: an action the block uses is not in the tenant's `alerts/alert_actions` |

The conditions and their reasons are in [elastic-1.0](platforms/elastic-1.0.md#advisories), [sysdig-1.1](platforms/sysdig-1.1.md#diagnostics), [bitdefender-1.0](platforms/bitdefender-1.0.md#advisories), [graylog-1.0](platforms/graylog-1.0.md#advisories), [google-secops-1.0](platforms/google-secops-1.0.md#advisories), [microsoft-defender-1.0](platforms/microsoft-defender-1.0.md#advisories), [harfanglab-1.0](platforms/harfanglab-1.0.md#advisories), [splunk-1.0](platforms/splunk-1.0.md#frequencies), [splunk-2.0](platforms/splunk-2.0.md#advisories), and [harfanglab-1.0](platforms/harfanglab-1.0.md#tenant-setup) (`harfanglab_source_id_deprecated`).

### Platform setup

A platform spec MAY require validation to report a tenant's setup that its rules cannot deploy with, as an error, under the code of the [configuration](configuration.md) finding (`missing_field` for a key that must be set). Unlike an advisory, such a finding sets `VALIDATION_ERROR_RAISED`. The `configuration` check reports it; where the condition reads the workspace's rules, it reads every rule of the workspace index.

| Platform | Code | When |
|----------|------|------|
| HarfangLab | `missing_field` | A tenant sets no source key at all, or no source of a kind that a rule of the workspace deploys, `DELETION` and `INERT` aside ([harfanglab-1.0](platforms/harfanglab-1.0.md#tenant-setup) 1.22) |

### Language diagnostics

A language spec MAY define diagnostics with stable codes. Its errors fail static validation like a constraint code. Its warnings are reported like advisories and never set `VALIDATION_ERROR_RAISED`. The Graylog dialect of the Lucene engine adds `graylog_leading_wildcard`, `graylog_regex_unsupported`, and `graylog_open_range` (errors) and `graylog_regex_operator`, `graylog_regex_quote`, `graylog_double_backslash`, and `graylog_analyzed_field` (warnings) ([graylog-1.0](platforms/graylog-1.0.md#query-diagnostics)). The YARA codes are in [yara-1.0](languages/yara-1.0.md#diagnostics): every `yara_*` error fails the rule (`yara_x_only_syntax` among them, under a profile that refuses YARA-X-only syntax), and the warnings are `yara_slow_pattern`, `yara_entrypoint_deprecated`, `yara_suspicious_expression`, `yara_engine_version` (under a profile that names its agents' engines), `yara_module_unconfirmed`, and `yara_meta_missing`. `yara_x_incompatible` is retired and never reported. A Microsoft Defender block is also checked against its query's inferred output: `microsoft_defender_column_not_in_output` and `microsoft_defender_required_columns` (errors), `microsoft_defender_column_type` and `microsoft_defender_nrt_query` (warnings), and `microsoft_defender_unprojected_output` (a note, which never fails a run). `microsoft_defender_xdr_schedule` is retired and never reported. `microsoft_defender_custom_details_limit` and `microsoft_defender_placeholder_limit` are constraint errors, like `microsoft_defender_entity_identifier` ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md#query-checks)). The Exabeam Query Language codes are in [exabeam-1.0](languages/exabeam-1.0.md#diagnostics): every `exabeam_*` language error fails the rule, and its warnings are `exabeam_mixed_boolean`, `exabeam_implicit_and`, `exabeam_single_group`, `exabeam_pipe_misuse`, `exabeam_wildcard_in_phrase`, `exabeam_unquoted_value`, `exabeam_legacy_regex`, `exabeam_unknown_field`, `exabeam_string_field_number`, and `exabeam_unknown_value`. The YARA-L codes are in [yara-l-1.0](languages/yara-l-1.0.md#diagnostics): every `yaral_*` error fails the rule, and the warnings are `yaral_deprecated_field`, `yaral_unfiltered_event`, `yaral_leading_wildcard_regex`, `yaral_reference_list_deprecated`, and `yaral_string_escape`. The S1QL codes are in [s1ql-1.0](languages/s1ql-1.0.md#diagnostics): every `s1ql_*` language error fails the rule (`s1ql_parse_error`, `s1ql_pipe_in_rule`, `s1ql_legacy_operator`, and `s1ql_shortcut_field` among them), and so does every error of a `system: sentinel_one` hunt, checked under the `search` profile, whose own codes are `s1ql_unknown_command`, `s1ql_sort_direction`, `s1ql_columns_star`, `s1ql_command_position`, `s1ql_duplicate_let`, `s1ql_ambiguous_hyphen`, `s1ql_named_subquery`, `s1ql_first_last_without_sort`, `s1ql_nolimit_subquery`, `s1ql_dot_quote`, `s1ql_presence_in_expression`, and `s1ql_subquery_position`; the warnings are `s1ql_literal_backslash`, `s1ql_regex_dot`, `s1ql_hyphen_field`, `s1ql_all_field_search`, `s1ql_event_type_case`, `s1ql_subquery_leading_not`, and the warning forms of `s1ql_legacy_operator` (`In (`) and `s1ql_regex_backslash` (a dropped backslash before a dot); `s1ql_field_near_miss`, `s1ql_ocsf_field` and `s1ql_ocsf_value` are hints. The Datadog search syntax codes are in [datadog-1.0](languages/datadog-1.0.md#diagnostics): every `datadog_*` language error fails the rule (`datadog_full_text_in_rule`, `datadog_unescaped_colon`, and `datadog_comparison_without_colon` among them), the warnings are `datadog_mixed_boolean`, `datadog_lowercase_operator`, `datadog_curly_quote`, `datadog_wildcard_in_phrase`, `datadog_symbol_operator`, `datadog_detached_operator`, `datadog_calculated_field_in_rule`, `datadog_duration_in_rule`, `datadog_cidr_as_value`, `datadog_slash_regex`, `datadog_or_free_text`, `datadog_pipelines_only`, and the mixed-bracket form of `datadog_range`, and `datadog_unknown_attribute` is a hint. The Sigma codes are in [sigma-1.0](languages/sigma-1.0.md#diagnostics): every `sigma_*` error fails the rule (`sigma_parse_error`, `sigma_duplicate_key`, `sigma_missing_attribute`, `sigma_attribute_type`, `sigma_unknown_identifier`, `sigma_pattern_matches_none`, `sigma_unknown_modifier`, `sigma_modifier_combination`, `sigma_invalid_regex`, `sigma_invalid_cidr`, `sigma_aggregation` (under the `harfanglab` dialect only for `count()`), and `sigma_comparison_decimal`, `sigma_modifier_unsupported`, and, where HarfangLab's tenant is known to refuse the name, `sigma_unknown_logsource` and `sigma_unknown_field` under the `harfanglab` dialect), the warnings are `sigma_unused_identifier`, and `sigma_aggregation` other than `count()` and the other `sigma_unknown_logsource` and `sigma_unknown_field` under the `harfanglab` dialect, and the warning forms of the codes that name one, and `sigma_all_of_them`, `sigma_unknown_attribute`, and the standard dialect's `sigma_unknown_logsource` and `sigma_unknown_field` are hints. A HarfangLab `sigma` block is checked under the `harfanglab` dialect, on the document deploy assembles ([harfanglab-1.0](platforms/harfanglab-1.0.md#sigma-language-and-dialect)).

The CQL codes (`cql_*`) are in [crowdstrike-1.0](platforms/crowdstrike-1.0.md#query-diagnostics): sixteen errors, five warnings and one hint. The Carbon Black dialect of the Lucene engine adds the warning `cbc_unknown_field` and reports `lucene_bare_term` and `lucene_elasticsearch_only` as warnings ([carbon-black-cloud-1.0](platforms/carbon-black-cloud-1.0.md#query-language)).

### Query validation

Commands: `opentide validate query` (offline, the default) and `opentide validate query --platform <id> --live` (the tenant check).

**Offline**, the analysis engine parses each query in its platform's language, with no tenant, credentials, or network. It is the `queries` check of `opentide validate` on its own, and it also takes a query file (`.kql`, `.spl`, `.yar`, `.s1ql`, ...). A platform with no offline parser refuses offline and names `--live`. SentinelOne rule queries (`condition.single_event.query`, `condition.correlation.sub_queries[].query`, `.s1ql` files) are checked offline against [S1QL 2.0](languages/s1ql-1.0.md), profile `rule`, and a `system: sentinel_one` hunt, which is PowerQuery, under its profile `search` ([sentinel-one-1.0](platforms/sentinel-one-1.0.md#query-validation)). HarfangLab and Bitdefender YARA (`.yar`, `.yara`), Google SecOps YARA-L (`.yaral`, `.yl2`), the Sysdig Falco condition, Graylog queries (`.lucene` under `--platform graylog`, the Graylog dialect), the Exabeam Query Language (sequence queries, `system: exabeam` hunts, `.exabeam` files), and the Datadog search syntax (rule queries, `system: datadog` hunts, `.datadog` files) are checked offline.

CrowdStrike CQL (the block's query, `system: crowdstrike` hunts, `.cql` files) and Carbon Black Cloud Lucene (the block's query, `system: carbon_black_cloud` hunts, and `.lucene` files under `--platform carbon_black_cloud`, the Carbon Black dialect) are checked offline too ([crowdstrike-1.0](platforms/crowdstrike-1.0.md#query-validation), [carbon-black-cloud-1.0](platforms/carbon-black-cloud-1.0.md#query-validation)). Hunts are checked by `opentide validate`; `opentide validate query` reads the platform blocks and the query files it is given.

**`--live`** sends a platform's rule queries to its tenants. The table is the `--live` allowlist:

| Platform | Supported |
|----------|-----------|
| `sentinel` | yes |
| `microsoft_defender` | yes |
| `splunk` | yes |
| `sentinel_one` | yes: a PowerQuery run (`POST /web/api/v2.1/dv/events/pq`) over the rule query as an initial filter. It approximates STAR rule creation, the authority, and misses what STAR refuses and PowerQuery takes ([sentinel-one-1.0](platforms/sentinel-one-1.0.md#query-validation)). S1QL is also checked offline |
| `carbon_black_cloud` | yes |
| `elastic` | yes, live only: Kibana rule preview and the Elasticsearch checks ([elastic-1.0](platforms/elastic-1.0.md#query-validation)) |
| `google_secops` | yes: `verifyRuleText` compiles the assembled rule and creates nothing ([google-secops-1.0](platforms/google-secops-1.0.md#query-validation)). YARA-L is also checked offline |
| `crowdstrike` | no. CQL is checked offline ([crowdstrike-1.0](platforms/crowdstrike-1.0.md#query-validation)) |
| `harfanglab` | Sigma rules: yes, a dry run of the rule's create, which stores nothing ([harfanglab-1.0](platforms/harfanglab-1.0.md#tenant-check-of-a-sigma-rule)). YARA files: no. Both are also checked offline |
| `sysdig` | no. The Falco condition is checked offline ([sysdig-1.1](platforms/sysdig-1.1.md#query-validation)) |
| `bitdefender` | no. Constraints, criteria, and YARA are checked offline by `opentide validate` ([bitdefender-1.0](platforms/bitdefender-1.0.md#query-validation)) |
| `graylog` | yes: `POST /api/search/validate`, on Graylog 6.3 to 7.2 ([graylog-1.0](platforms/graylog-1.0.md#query-validation)) |
| `exabeam` | yes, the filter only: Exabeam Search over the last 15 minutes; the rule's condition is checked offline ([exabeam-1.0](platforms/exabeam-1.0.md#query-validation)) |
| `datadog` | yes: `POST /api/v2/security_monitoring/rules/validation` checks the whole compiled rule and creates nothing; a search goes to Logs Search over the last minute ([datadog-1.0](platforms/datadog-1.0.md#query-validation)) |

`--live` requires platform credentials and enabled configuration, and validates deployed or planned rule queries against the live platform API. `crowdstrike`, `sysdig`, and `bitdefender` report `supported: false` for `--live` ([platforms](platforms/index.md#query-validation-platforms)) and MUST NOT report a pass; nor may a HarfangLab YARA file be reported as checked. An offline check MUST NOT be reported as a tenant check. A query that took longer than the `max_runtime` of `lint.toml` is a [lint finding](linting.md#findings-of-a-run-on-a-tenant) beside the check's result, which it does not change. Elastic's query language (KQL, Lucene, EQL, or ES|QL) comes from each rule's block: its `type`, and `language` for the types that take one.

### Specifications-repo fixture checker

This repository’s CI (`scripts/object_fixtures.py`) is **not** `opentide validate`. It proves object-spec field types against fixtures without a Pydantic runtime. Codes below are checker codes; they are distinct from the `ValidateCheck` identifiers (`uuid-format`, `schema`, …).

| Fixture | Checker code |
|---------|--------------|
| [fixtures/invalid/threat-impact-as-string.yaml](../fixtures/invalid/threat-impact-as-string.yaml) | `field_not_list` |
| [fixtures/invalid/threat-leverage-semicolon.yaml](../fixtures/invalid/threat-leverage-semicolon.yaml) | `packed_vocab_string` |
| [fixtures/invalid/threat-impact-semicolon.yaml](../fixtures/invalid/threat-impact-semicolon.yaml) | `packed_vocab_string` |
| [fixtures/invalid/threat-leverage-semicolon-list-item.yaml](../fixtures/invalid/threat-leverage-semicolon-list-item.yaml) | `packed_vocab_string` |
| [fixtures/invalid/threat-impact-empty.yaml](../fixtures/invalid/threat-impact-empty.yaml) | `empty_vocab_list` |
| [fixtures/invalid/threat-leverage-empty.yaml](../fixtures/invalid/threat-leverage-empty.yaml) | `empty_vocab_list` |
| [fixtures/invalid/threat-leverage-high.yaml](../fixtures/invalid/threat-leverage-high.yaml) | `unknown_vocab_value` |
| [fixtures/invalid/threat-actors-string-list.yaml](../fixtures/invalid/threat-actors-string-list.yaml) | `actors_not_objects` |
| [fixtures/invalid/threat-actors-not-list.yaml](../fixtures/invalid/threat-actors-not-list.yaml) | `actors_not_objects` |
| [fixtures/invalid/threat-actor-missing-name.yaml](../fixtures/invalid/threat-actor-missing-name.yaml) | `actor_missing_name` |
| [fixtures/invalid/threat-actor-unscoped.yaml](../fixtures/invalid/threat-actor-unscoped.yaml) | `actor_unscoped` |
| [fixtures/invalid/threat-actor-wrong-stage.yaml](../fixtures/invalid/threat-actor-wrong-stage.yaml) | `actor_unknown` |
| [fixtures/invalid/threat-missing-body.yaml](../fixtures/invalid/threat-missing-body.yaml) | `missing_threat_body` |
| [fixtures/valid/threat-1.1.yaml](../fixtures/valid/threat-1.1.yaml) | Passes `threat::1.1`; chaining relations are `sequence::precedes` and `sequence::succeeds` |
| [fixtures/valid/threat-chaining-preceeds-1.0.yaml](../fixtures/valid/threat-chaining-preceeds-1.0.yaml) | Passes `threat::1.0` with the deprecated `preceeds` (a deprecation warning in `opentide validate`) |
| [fixtures/invalid/threat-chaining-preceeds-1.1.yaml](../fixtures/invalid/threat-chaining-preceeds-1.1.yaml) | Fails `schema`/vocabulary on `threat::1.1`; checker code `chaining_relation_unknown` |
| [fixtures/invalid/rule-bad-uuid.yaml](../fixtures/invalid/rule-bad-uuid.yaml) | `invalid_uuid` |
| [fixtures/invalid/rule-nil-uuid.yaml](../fixtures/invalid/rule-nil-uuid.yaml) | `invalid_uuid` |
| [fixtures/invalid/rule-max-uuid.yaml](../fixtures/invalid/rule-max-uuid.yaml) | `invalid_uuid` |
| [fixtures/invalid/rule-v9-uuid.yaml](../fixtures/invalid/rule-v9-uuid.yaml) | `invalid_uuid` |
| [fixtures/invalid/objective-v1-uuid.yaml](../fixtures/invalid/objective-v1-uuid.yaml) | `invalid_uuid` |
| [fixtures/invalid/rule-unknown-schema.yaml](../fixtures/invalid/rule-unknown-schema.yaml) | `unknown_schema` |
| [fixtures/invalid/rule-missing-metadata.yaml](../fixtures/invalid/rule-missing-metadata.yaml) | `missing_metadata` |
| [fixtures/invalid/rule-reviewed-bad-date.yaml](../fixtures/invalid/rule-reviewed-bad-date.yaml) | `invalid_reviewed` |
| [fixtures/invalid/rule-1.0-reviewed.yaml](../fixtures/invalid/rule-1.0-reviewed.yaml) | `reviewed_not_in_schema` |
| [fixtures/invalid/rule-2.0-configurations.yaml](../fixtures/invalid/rule-2.0-configurations.yaml) | `rule_legacy_key` |
| [fixtures/invalid/rule-2.0-platforms.yaml](../fixtures/invalid/rule-2.0-platforms.yaml) | `rule_legacy_key` |
| [fixtures/invalid/rule-2.0-root-keys.yaml](../fixtures/invalid/rule-2.0-root-keys.yaml) | `rule_legacy_key` |
| [fixtures/invalid/rule-2.0-legacy-body.yaml](../fixtures/invalid/rule-2.0-legacy-body.yaml) | `rule_legacy_key` |
| [fixtures/invalid/rule-2.0-missing-body.yaml](../fixtures/invalid/rule-2.0-missing-body.yaml) | `missing_field` |
| [fixtures/invalid/rule-1.1-rule-body.yaml](../fixtures/invalid/rule-1.1-rule-body.yaml) | `rule_body_requires_2_0` |
| [fixtures/invalid/rule-2.0-platform-unknown.yaml](../fixtures/invalid/rule-2.0-platform-unknown.yaml) | `rule_platform_unknown` |
| [fixtures/invalid/rule-2.0-platform-on-rule.yaml](../fixtures/invalid/rule-2.0-platform-on-rule.yaml) | `unknown_key` |
| [fixtures/invalid/rule-2.0-block-no-status.yaml](../fixtures/invalid/rule-2.0-block-no-status.yaml) | `missing_field` |
| [fixtures/invalid/rule-2.0-block-no-alert-severity.yaml](../fixtures/invalid/rule-2.0-block-no-alert-severity.yaml) | `missing_field` |
| [fixtures/invalid/rule-2.0-block-contributors.yaml](../fixtures/invalid/rule-2.0-block-contributors.yaml) | `rule_legacy_key` |
| [fixtures/invalid/rule-2.0-block-schema.yaml](../fixtures/invalid/rule-2.0-block-schema.yaml) | `rule_block_schema` |
| [fixtures/invalid/rule-2.0-contract.yaml](../fixtures/invalid/rule-2.0-contract.yaml) | `unknown_key` |
| [fixtures/invalid/rule-2.0-requirements.yaml](../fixtures/invalid/rule-2.0-requirements.yaml) | `rule_requirement_duplicate` |
| [fixtures/invalid/rule-2.0-fidelity.yaml](../fixtures/invalid/rule-2.0-fidelity.yaml) | `false_positive_duplicate` |
| [fixtures/invalid/rule-2.0-analysis.yaml](../fixtures/invalid/rule-2.0-analysis.yaml) | `empty_analysis_step` |
| [fixtures/invalid/rule-2.0-empty-analysis.yaml](../fixtures/invalid/rule-2.0-empty-analysis.yaml) | `empty_analysis` |
| [fixtures/invalid/rule-2.0-searches.yaml](../fixtures/invalid/rule-2.0-searches.yaml) | `search_language` |
| [fixtures/invalid/rule-2.0-search-query.yaml](../fixtures/invalid/rule-2.0-search-query.yaml) | `exabeam_parse_error` |
| [fixtures/invalid/objective-no-signals.yaml](../fixtures/invalid/objective-no-signals.yaml) | `empty_signals` |
| [fixtures/invalid/objective-signal-entry-mixed.yaml](../fixtures/invalid/objective-signal-entry-mixed.yaml) | `signal_entry_mixed` |
| [fixtures/invalid/objective-signal-bad-uuid.yaml](../fixtures/invalid/objective-signal-bad-uuid.yaml) | `invalid_uuid` |
| [fixtures/invalid/objective-2.0-no-requirements.yaml](../fixtures/invalid/objective-2.0-no-requirements.yaml) | `empty_requirements` |
| [fixtures/invalid/objective-2.0-legacy-keys.yaml](../fixtures/invalid/objective-2.0-legacy-keys.yaml) | `unknown_key` |
| [fixtures/invalid/objective-2.0-requirement-entry-mixed.yaml](../fixtures/invalid/objective-2.0-requirement-entry-mixed.yaml) | `requirement_entry_mixed` |
| [fixtures/invalid/objective-1.0-signal-binding.yaml](../fixtures/invalid/objective-1.0-signal-binding.yaml) | `binding_requires_1_1` |
| [fixtures/invalid/rule-elastic-esql-index.yaml](../fixtures/invalid/rule-elastic-esql-index.yaml) | `esql_source` (also `language` and `suppression_shape`) |
| [fixtures/invalid/rule-search-language.yaml](../fixtures/invalid/rule-search-language.yaml) | `search_language` |
| [fixtures/invalid/rule-sysdig-tuning-output.yaml](../fixtures/invalid/rule-sysdig-tuning-output.yaml) | `sysdig_tuning_keys` (also `sysdig_exception_shape`) |
| [fixtures/invalid/rule-sysdig-policy-name.yaml](../fixtures/invalid/rule-sysdig-policy-name.yaml) | `sysdig_policy_id` (a policy given by name) |
| [fixtures/invalid/rule-sysdig-policy-id.yaml](../fixtures/invalid/rule-sysdig-policy-id.yaml) | `sysdig_policy_id` |
| [fixtures/invalid/rule-sysdig-policies-empty.yaml](../fixtures/invalid/rule-sysdig-policies-empty.yaml) | `sysdig_policy_required` |
| [fixtures/invalid/rule-sysdig-source-unknown.yaml](../fixtures/invalid/rule-sysdig-source-unknown.yaml) | `sysdig_source_unknown` |
| [fixtures/invalid/rule-sysdig-source-observation.yaml](../fixtures/invalid/rule-sysdig-source-observation.yaml) | `sysdig_source_managed_only` |
| [fixtures/invalid/rule-harfanglab-sigma-and-yara.yaml](../fixtures/invalid/rule-harfanglab-sigma-and-yara.yaml) | `harfanglab_rule_kind` |
| [fixtures/invalid/rule-harfanglab-yara-both-forms.yaml](../fixtures/invalid/rule-harfanglab-yara-both-forms.yaml) | `harfanglab_yara_form` |
| [fixtures/invalid/rule-harfanglab-sigma-name-length.yaml](../fixtures/invalid/rule-harfanglab-sigma-name-length.yaml) | `harfanglab_sigma_name` |
| [fixtures/invalid/rule-harfanglab-sigma-group-mixed.yaml](../fixtures/invalid/rule-harfanglab-sigma-group-mixed.yaml) | `harfanglab_sigma_group_mixed` |
| [fixtures/invalid/rule-harfanglab-sigma-group-empty.yaml](../fixtures/invalid/rule-harfanglab-sigma-group-empty.yaml) | `harfanglab_sigma_empty` |
| [fixtures/invalid/rule-harfanglab-yara-os-duplicate.yaml](../fixtures/invalid/rule-harfanglab-yara-os-duplicate.yaml) | `harfanglab_yara_os` |
| [fixtures/invalid/rule-harfanglab-yara-os-unknown.yaml](../fixtures/invalid/rule-harfanglab-yara-os-unknown.yaml) | `harfanglab_yara_os` |
| [fixtures/invalid/rule-harfanglab-yara-score-range.yaml](../fixtures/invalid/rule-harfanglab-yara-score-range.yaml) | `harfanglab_yara_score` |
| [fixtures/invalid/rule-harfanglab-yara-include.yaml](../fixtures/invalid/rule-harfanglab-yara-include.yaml) | `yara_include` |
| [fixtures/invalid/rule-yara-signature-alias.yaml](../fixtures/invalid/rule-yara-signature-alias.yaml) | `yara_signature_alias` |
| [fixtures/invalid/rule-bitdefender-two-kinds.yaml](../fixtures/invalid/rule-bitdefender-two-kinds.yaml) | `bitdefender_rule_kind` |
| [fixtures/invalid/rule-bitdefender-exclusion.yaml](../fixtures/invalid/rule-bitdefender-exclusion.yaml) | `bitdefender_rule_kind` |
| [fixtures/invalid/rule-bitdefender-criterion-field.yaml](../fixtures/invalid/rule-bitdefender-criterion-field.yaml) | `bitdefender_criterion_field` |
| [fixtures/invalid/rule-bitdefender-kill-on-yara.yaml](../fixtures/invalid/rule-bitdefender-kill-on-yara.yaml) | `bitdefender_action_scope` |
| [fixtures/invalid/rule-graylog-condition.yaml](../fixtures/invalid/rule-graylog-condition.yaml) | `graylog_aggregation` |
| [fixtures/invalid/rule-graylog-event-field.yaml](../fixtures/invalid/rule-graylog-event-field.yaml) | `graylog_event_field` |
| [fixtures/invalid/rule-graylog-event-key.yaml](../fixtures/invalid/rule-graylog-event-key.yaml) | `graylog_event_key` |
| [fixtures/invalid/rule-graylog-schedule.yaml](../fixtures/invalid/rule-graylog-schedule.yaml) | `graylog_schedule` |
| [fixtures/invalid/rule-exabeam-correlation-single.yaml](../fixtures/invalid/rule-exabeam-correlation-single.yaml) | `exabeam_correlation` |
| [fixtures/invalid/rule-exabeam-threshold-operator.yaml](../fixtures/invalid/rule-exabeam-threshold-operator.yaml) | `exabeam_threshold_operator` |
| [fixtures/invalid/rule-exabeam-context-table-threshold.yaml](../fixtures/invalid/rule-exabeam-context-table-threshold.yaml) | `exabeam_context_table_trigger` |
| [fixtures/invalid/rule-exabeam-delay.yaml](../fixtures/invalid/rule-exabeam-delay.yaml) | `exabeam_duration` |
| [fixtures/invalid/rule-exabeam-advanced-query.yaml](../fixtures/invalid/rule-exabeam-advanced-query.yaml) | `exabeam_advanced_in_rule` (a language code) |
| [fixtures/invalid/rule-google-secops-section-header.yaml](../fixtures/invalid/rule-google-secops-section-header.yaml) | `yaral_section_header` |
| [fixtures/invalid/rule-google-secops-condition-comment.yaml](../fixtures/invalid/rule-google-secops-condition-comment.yaml) | `yaral_section_empty` |
| [fixtures/invalid/rule-google-secops-sliding-no-pivot.yaml](../fixtures/invalid/rule-google-secops-sliding-no-pivot.yaml) | `yaral_match_shape` |
| [fixtures/invalid/rule-google-secops-missing-condition.yaml](../fixtures/invalid/rule-google-secops-missing-condition.yaml) | `yaral_section_missing` |
| [fixtures/invalid/rule-google-secops-hourly.yaml](../fixtures/invalid/rule-google-secops-hourly.yaml) | `google_secops_run_frequency` (also `google_secops_schedule`) |
| [fixtures/invalid/rule-google-secops-meta-reserved.yaml](../fixtures/invalid/rule-google-secops-meta-reserved.yaml) | `google_secops_meta_key` |
| [fixtures/invalid/rule-sentinel-entity-mappings.yaml](../fixtures/invalid/rule-sentinel-entity-mappings.yaml) | `sentinel_entity_mapping_limit` |
| [fixtures/invalid/rule-sentinel-entity-identifiers.yaml](../fixtures/invalid/rule-sentinel-entity-identifiers.yaml) | `sentinel_entity_mapping_limit` |
| [fixtures/invalid/rule-sentinel-custom-details-limit.yaml](../fixtures/invalid/rule-sentinel-custom-details-limit.yaml) | `sentinel_custom_details_limit` |
| [fixtures/invalid/rule-microsoft-defender-lookback-nrt.yaml](../fixtures/invalid/rule-microsoft-defender-lookback-nrt.yaml) | `microsoft_defender_lookback` |
| [fixtures/invalid/rule-microsoft-defender-entity-field.yaml](../fixtures/invalid/rule-microsoft-defender-entity-field.yaml) | `microsoft_defender_entity_mapping` |
| [fixtures/invalid/rule-microsoft-defender-action-target.yaml](../fixtures/invalid/rule-microsoft-defender-action-target.yaml) | `microsoft_defender_action_target` |
| [fixtures/invalid/rule-microsoft-defender-unknown-key.yaml](../fixtures/invalid/rule-microsoft-defender-unknown-key.yaml) | `unknown_field` |
| [fixtures/invalid/rule-microsoft-defender-entity-identifiers.yaml](../fixtures/invalid/rule-microsoft-defender-entity-identifiers.yaml) | `microsoft_defender_entity_identifier` |
| [fixtures/invalid/rule-microsoft-defender-custom-details-limit.yaml](../fixtures/invalid/rule-microsoft-defender-custom-details-limit.yaml) | `microsoft_defender_custom_details_limit` |
| [fixtures/invalid/rule-microsoft-defender-placeholder-limit.yaml](../fixtures/invalid/rule-microsoft-defender-placeholder-limit.yaml) | `microsoft_defender_placeholder_limit` |
| [fixtures/invalid/rule-microsoft-defender-lookback-max.yaml](../fixtures/invalid/rule-microsoft-defender-lookback-max.yaml) | `microsoft_defender_lookback` |
| [fixtures/invalid/rule-datadog-method-hardcoded.yaml](../fixtures/invalid/rule-datadog-method-hardcoded.yaml) | `datadog_method_unsupported` |
| [fixtures/invalid/rule-datadog-window.yaml](../fixtures/invalid/rule-datadog-window.yaml) | `datadog_duration` |
| [fixtures/invalid/rule-datadog-window-order.yaml](../fixtures/invalid/rule-datadog-window-order.yaml) | `datadog_window_order` |
| [fixtures/invalid/rule-datadog-query-name.yaml](../fixtures/invalid/rule-datadog-query-name.yaml) | `datadog_query_name` |
| [fixtures/invalid/rule-datadog-two-measures.yaml](../fixtures/invalid/rule-datadog-two-measures.yaml) | `datadog_measure` |
| [fixtures/invalid/rule-datadog-bucket-threshold.yaml](../fixtures/invalid/rule-datadog-bucket-threshold.yaml) | `datadog_detection_option` |
| [fixtures/invalid/rule-datadog-signal-group-by.yaml](../fixtures/invalid/rule-datadog-signal-group-by.yaml) | `datadog_signal_group_by` |
| [fixtures/invalid/rule-datadog-condition-order.yaml](../fixtures/invalid/rule-datadog-condition-order.yaml) | `datadog_condition` |
| [fixtures/invalid/rule-datadog-severity.yaml](../fixtures/invalid/rule-datadog-severity.yaml) | `datadog_severity` |
| [fixtures/invalid/rule-datadog-case-name.yaml](../fixtures/invalid/rule-datadog-case-name.yaml) | `datadog_case_name` |
| [fixtures/invalid/rule-datadog-tag.yaml](../fixtures/invalid/rule-datadog-tag.yaml) | `datadog_tag` |
| [fixtures/invalid/rule-datadog-third-party-case-query.yaml](../fixtures/invalid/rule-datadog-third-party-case-query.yaml) | `datadog_third_party` |
| [fixtures/invalid/rule-datadog-sequence-one-step.yaml](../fixtures/invalid/rule-datadog-sequence-one-step.yaml) | `datadog_sequence` |
| [fixtures/invalid/rule-datadog-schedule-timezone.yaml](../fixtures/invalid/rule-datadog-schedule-timezone.yaml) | `datadog_schedule` |
| [fixtures/invalid/rule-datadog-calculated-field-unscheduled.yaml](../fixtures/invalid/rule-datadog-calculated-field-unscheduled.yaml) | `datadog_calculated_field` |
| [fixtures/invalid/rule-datadog-rules-not-signals.yaml](../fixtures/invalid/rule-datadog-rules-not-signals.yaml) | `datadog_rule_reference` |
| [fixtures/invalid/rule-splunk-2.0-action-unknown.yaml](../fixtures/invalid/rule-splunk-2.0-action-unknown.yaml) | `splunk_action_unknown` |
| [fixtures/invalid/rule-splunk-2.0-advanced-owned.yaml](../fixtures/invalid/rule-splunk-2.0-advanced-owned.yaml) | `splunk_advanced_key_owned` |
| [fixtures/invalid/rule-splunk-2.0-advanced-unknown.yaml](../fixtures/invalid/rule-splunk-2.0-advanced-unknown.yaml) | `splunk_advanced_key_unknown` |
| [fixtures/invalid/rule-splunk-2.0-bad-enum.yaml](../fixtures/invalid/rule-splunk-2.0-bad-enum.yaml) | `schema_validation` |
| [fixtures/invalid/rule-splunk-2.0-cron.yaml](../fixtures/invalid/rule-splunk-2.0-cron.yaml) | `splunk_cron_invalid` |
| [fixtures/invalid/rule-splunk-2.0-detection-type.yaml](../fixtures/invalid/rule-splunk-2.0-detection-type.yaml) | `splunk_detection_type_reserved` |
| [fixtures/invalid/rule-splunk-2.0-es-name-long.yaml](../fixtures/invalid/rule-splunk-2.0-es-name-long.yaml) | `splunk_es_name_too_long` |
| [fixtures/invalid/rule-splunk-2.0-param-invalid.yaml](../fixtures/invalid/rule-splunk-2.0-param-invalid.yaml) | `splunk_action_param_invalid` |
| [fixtures/invalid/rule-splunk-2.0-param-missing.yaml](../fixtures/invalid/rule-splunk-2.0-param-missing.yaml) | `splunk_action_param_missing` |
| [fixtures/invalid/rule-splunk-2.0-param-unknown.yaml](../fixtures/invalid/rule-splunk-2.0-param-unknown.yaml) | `splunk_action_param_unknown` |
| [fixtures/invalid/rule-splunk-2.0-schedule-conflict.yaml](../fixtures/invalid/rule-splunk-2.0-schedule-conflict.yaml) | `splunk_schedule_conflict` |
| [fixtures/invalid/rule-splunk-2.0-time.yaml](../fixtures/invalid/rule-splunk-2.0-time.yaml) | `splunk_time_invalid` |
| [fixtures/invalid/rule-splunk-2.0-continuous-forced.yaml](../fixtures/invalid/rule-splunk-2.0-continuous-forced.yaml) | `splunk_continuous_forced` |
| [fixtures/invalid/rule-splunk-2.0-rss-name.yaml](../fixtures/invalid/rule-splunk-2.0-rss-name.yaml) | `splunk_rss_name` |
| [fixtures/invalid/rule-splunk-2.0-throttle-fields.yaml](../fixtures/invalid/rule-splunk-2.0-throttle-fields.yaml) | `splunk_throttle_fields_missing` |
| [fixtures/invalid/rule-splunk-2.0-trigger-missing.yaml](../fixtures/invalid/rule-splunk-2.0-trigger-missing.yaml) | `splunk_trigger_missing` |
| [fixtures/invalid/rule-splunk-2.0-trigger-unused.yaml](../fixtures/invalid/rule-splunk-2.0-trigger-unused.yaml) | `splunk_trigger_unused` |
| [fixtures/invalid/rule-splunk-2.0-trigger.yaml](../fixtures/invalid/rule-splunk-2.0-trigger.yaml) | `splunk_trigger_incomplete` |
| [fixtures/invalid/rule-splunk-2.0-unknown-key.yaml](../fixtures/invalid/rule-splunk-2.0-unknown-key.yaml) | `unknown_field` |
| [fixtures/invalid/rule-splunk-frequency.yaml](../fixtures/invalid/rule-splunk-frequency.yaml) | `splunk_frequency` |
| [fixtures/invalid/rule-splunk-legacy.yaml](../fixtures/invalid/rule-splunk-legacy.yaml) | `unknown_field` |
| [fixtures/sharing/invalid/unknown-distribution.toml](../fixtures/sharing/invalid/unknown-distribution.toml) | `unknown_key` |
| [fixtures/sharing/invalid/legacy-targets-table.toml](../fixtures/sharing/invalid/legacy-targets-table.toml) | `unknown_key` |
| [fixtures/sharing/invalid/duplicate-name.toml](../fixtures/sharing/invalid/duplicate-name.toml) | `duplicate_name` |
| [fixtures/sharing/invalid/missing-url.toml](../fixtures/sharing/invalid/missing-url.toml) | `missing_field` |
| [fixtures/sharing/invalid/bad-name.toml](../fixtures/sharing/invalid/bad-name.toml) | `name_invalid` |
| [fixtures/sharing/invalid/bad-max-tlp.toml](../fixtures/sharing/invalid/bad-max-tlp.toml) | `max_tlp_unknown` |
| [fixtures/sharing/invalid/missing-max-tlp.toml](../fixtures/sharing/invalid/missing-max-tlp.toml) | `missing_field` |
| [fixtures/sharing/invalid/bad-organisation-uuid.toml](../fixtures/sharing/invalid/bad-organisation-uuid.toml) | `organisation_uuid_invalid` |
| [fixtures/sharing/invalid/bad-object-type.toml](../fixtures/sharing/invalid/bad-object-type.toml) | `object_type_unknown` |
| [fixtures/deployment/invalid/bad-schema.json](../fixtures/deployment/invalid/bad-schema.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/uuid-mismatch.json](../fixtures/deployment/invalid/uuid-mismatch.json) | `deployment_state_uuid_mismatch` |
| [fixtures/deployment/invalid/noncanonical-uuid.json](../fixtures/deployment/invalid/noncanonical-uuid.json) | `deployment_state_uuid_mismatch` |
| [fixtures/deployment/invalid/numeric-id.json](../fixtures/deployment/invalid/numeric-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/leading-zero-sentinel-one-id.json](../fixtures/deployment/invalid/leading-zero-sentinel-one-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/empty-id.json](../fixtures/deployment/invalid/empty-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/whitespace-tenant.json](../fixtures/deployment/invalid/whitespace-tenant.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/unsupported-platform.json](../fixtures/deployment/invalid/unsupported-platform.json) | `deployment_state_platform` |
| [fixtures/deployment/invalid/bitdefender-bad-id.json](../fixtures/deployment/invalid/bitdefender-bad-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/bitdefender-uppercase-id.json](../fixtures/deployment/invalid/bitdefender-uppercase-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/graylog-bad-id.json](../fixtures/deployment/invalid/graylog-bad-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/exabeam-bad-id.json](../fixtures/deployment/invalid/exabeam-bad-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/exabeam-uppercase-id.json](../fixtures/deployment/invalid/exabeam-uppercase-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/google-secops-bare-uuid.json](../fixtures/deployment/invalid/google-secops-bare-uuid.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/google-secops-revision-id.json](../fixtures/deployment/invalid/google-secops-revision-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/sysdig-policy-name.json](../fixtures/deployment/invalid/sysdig-policy-name.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/sysdig-bare-id.json](../fixtures/deployment/invalid/sysdig-bare-id.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/sysdig-tuning-false.json](../fixtures/deployment/invalid/sysdig-tuning-false.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/sysdig-tuning-policies.json](../fixtures/deployment/invalid/sysdig-tuning-policies.json) | `deployment_state_shape` |
| [fixtures/deployment/invalid/rule-with-rule-id.yaml](../fixtures/deployment/invalid/rule-with-rule-id.yaml) | `external_id_in_rule` |
| [fixtures/deployment/invalid/rule-with-rule-id-tenant.yaml](../fixtures/deployment/invalid/rule-with-rule-id-tenant.yaml) | `external_id_in_rule` |
| [fixtures/deployment/invalid/rule-with-rule-id-bundle.yaml](../fixtures/deployment/invalid/rule-with-rule-id-bundle.yaml) | `external_id_in_rule` |

Deployment fixtures (`scripts/deployment_state_fixtures.py`) are checked against [schemas/deployment.state.1.0.schema.json](../schemas/deployment.state.1.0.schema.json) plus the filename rules the schema cannot see. Each invalid shard fixture is checked under the shard filename the checker assigns to it (a uuid that differs from `object_uuid` for `uuid-mismatch.json`, the uppercase spelling for `noncanonical-uuid.json`, the valid name otherwise). Each valid shard must be byte-identical to writer output, and no rule fixture in `fixtures/valid/`, `fixtures/platforms/`, or `fixtures/cross-object/` may carry a legacy external-id key.

Sharing fixtures (`scripts/sharing_fixtures.py`) also prove the merge rule: [override.toml](../fixtures/sharing/valid/override.toml) merged by `name` onto [sharing.toml](../fixtures/sharing/valid/sharing.toml) MUST equal [merged.toml](../fixtures/sharing/valid/merged.toml).

On a rule's `configurations.elastic` block the checker applies three of the [Elastic constraint codes](platforms/elastic-1.0.md#constraints), the ones the invalid Elastic fixture exercises: `language`, `esql_source`, and `suppression_shape`. They are the platform's own codes, so the checker and `opentide validate` report the same name. The other Elastic codes, and every other platform block, are left to opentide.

On a rule's `configurations.sysdig` block the checker applies the [Sysdig constraint codes](platforms/sysdig-1.1.md#constraints) that need no Falco parser or tenant, to every Sysdig block, whatever its declared revision: `sysdig_rule_shape`, `sysdig_tuning_keys`, `sysdig_priority`, `sysdig_source_unknown`, `sysdig_source_managed_only`, `sysdig_policy_id` (a policy given by name included), `sysdig_policy_required` (an empty list), `sysdig_exception_shape`, `sysdig_definition_name`, and `sysdig_definition_duplicate`. `sysdig_definition_order` and `sysdig_list_in_value` need the Falco tokenizer and are left to opentide.

On a rule's `configurations.bitdefender` block the checker applies the [Bitdefender constraint codes](platforms/bitdefender-1.0.md#constraints) that need only the spec's EDR field table: `bitdefender_rule_kind`, `bitdefender_target`, `bitdefender_criterion_shape`, `bitdefender_criterion_field` (for `process`, `file`, `connection`, and `registry`), `bitdefender_criterion_relation`, `bitdefender_criterion_value`, `bitdefender_action_scope`, `bitdefender_targets_shape`, `bitdefender_severity`, `bitdefender_yara_ascii`, and `bitdefender_yara_size`, plus the parser-free YARA codes on `yara.signature`. `bitdefender_criteria_combination` and the workspace check `bitdefender_name_duplicate` are left to opentide.

On a rule's `configurations.graylog` block the checker applies the [Graylog constraint codes](platforms/graylog-1.0.md#constraints) that need no query parser: `graylog_query_blank`, `graylog_list_shape`, `graylog_schedule` (a cron expression's field count only), `graylog_event_limit`, `graylog_aggregation` (the full condition grammar), `graylog_event_field`, `graylog_event_key`, `graylog_priority`, and `graylog_field_name`. The query's codes need the Graylog dialect and are left to the analysis engine.

On a rule's `configurations.exabeam` block the checker applies every [Exabeam constraint code](platforms/exabeam-1.0.md#constraints) but the workspace check `exabeam_name_duplicate`, reports an unknown key (as `unknown_field`) at the key's own path, and, on each sequence `query` (profile `rule`) and each `system: exabeam` hunt (profile `search`), the [Exabeam Query Language](languages/exabeam-1.0.md#diagnostics) errors that need no field catalogue, through the reference checker `scripts/exabeam_language.py`.
On a rule's `configurations.google_secops` block the checker applies the [Google SecOps constraint codes](platforms/google-secops-1.0.md#constraints) that need no YARA-L parser: `google_secops_rule_name`, `google_secops_severity`, `google_secops_run_frequency`, `google_secops_schedule`, and `google_secops_meta_key`. On its sections it applies the [YARA-L codes](languages/yara-l-1.0.md#diagnostics) that need no parser: `yaral_section_alias`, `yaral_section_empty`, `yaral_section_header`, `yaral_section_missing`, `yaral_match_shape`, `yaral_match_window`, and `yaral_option`. The workspace check `google_secops_name_duplicate` and the other YARA-L codes are left to opentide and the analysis engine.

On a rule's `configurations.harfanglab` block the checker applies `harfanglab_rule_kind`, `harfanglab_yara_form`, `harfanglab_yara_section_header`, `harfanglab_sigma_name` (on the rule's `name`), `harfanglab_sigma_group_mixed`, `harfanglab_sigma_empty`, `harfanglab_yara_os`, and `harfanglab_yara_score`. On any `yara.signature` it applies the [YARA codes](languages/yara-1.0.md#diagnostics) that need no YARA parser: `yara_signature_alias`, `yara_include`, `yara_empty_signature`, `yara_duplicate_rule`, and `yara_unknown_module` (an `import` of a module outside the [language's modules](languages/yara-1.0.md#modules)). The other YARA codes are left to the analysis engine.

On a rule's `configurations.splunk` block the checker reads `schema` first. On a 2.0 block it applies every [Splunk 2.0 constraint code](platforms/splunk-2.0.md#constraints) that reads the block alone, with the bundled action catalog; those that need the tenants have their own cases under `fixtures/platforms/splunk-2.0/invalid/`, each with its `splunk.toml`, run by `scripts/test_platform_splunk.py`. It does not check `advanced` keys against Splunk's own setting list. On a 1.0 block it checks the identifier, the block's root keys, and `splunk_frequency`.

On a rule's `configurations.sentinel` block the checker applies the [Sentinel limits](platforms/sentinel-1.0.md#limits): `sentinel_entity_mapping_limit` and `sentinel_custom_details_limit`.

On a rule's `configurations.microsoft_defender` block the checker applies every [Microsoft Defender constraint code](platforms/microsoft-defender-1.0.md#constraints) and reports an unknown key (as `unknown_field`) at the key's own path.

On a rule's `response.procedure.searches[]` the checker reports `search_language` when `language` is set with a `system` other than `elastic`, or with a value other than `kuery`, `lucene`, `eql`, or `esql` ([rule-1.1](objects/rule-1.1.md#searches-responsesearch)).

A packed semicolon string that happens to start with a valid token MUST still fail `packed_vocab_string`. Accepting only the first token is lossy and non-compliant.

### Issue severities

| Severity | Examples |
|----------|----------|
| `error` | Schema failure, duplicate UUID, invalid UUID, broken cross-ref, `external_id_in_rule`, invalid deployment-state shard |
| `warning` | Deprecated field usage, a [platform advisory](#platform-advisories) |
| `advisory` | A [lint](#lints) worth doing, where the team decides. Shown like a warning, never a failure |
| `info` | A platform advisory whose row says `info`, or a lint that asks a question |

### Environment signals

| Variable | Set when |
|----------|----------|
| `VALIDATION_ERROR_RAISED` | One or more errors |
| `VALIDATION_WARNING_RAISED` | One or more warnings |

### Parallel execution

Validation MAY parallelize per-object work and ID scans; worker count is resolved from object count and optional `--workers` flag.

## Relationships

- [linting.md](linting.md) and [evasion.md](evasion.md): the lints, their levels and settings
- [metadata.md](metadata.md) — UUID and schema requirements
- [versioning.md](versioning.md) — schema routing at validation time
- [vocabularies/format.md](vocabularies/format.md) — vocabulary conformance
- [metaschema-keywords.md](metaschema-keywords.md) — `tide.vocab`, `tide.meta.deprecation`
- [platforms/index.md](platforms/index.md) — query validation allowlist, external rule ids
- [deployment-state.md](deployment-state.md) — shard format and diagnostic codes
- [backtest.md](backtest.md) — `backtest.toml` and its `backtest_*` codes
- [drift.md](drift.md) — `drift.toml` and `drift_policy_invalid`
- Object specs — field requirements validated by Pydantic

## Defaults & overrides

Validation uses merged configuration for vocabulary and status enums. No separate validation config file. Scope defaults to full workspace.

## Examples

| Fixture | Expected result |
|---------|-----------------|
| [fixtures/valid/rule-1.0.yaml](../fixtures/valid/rule-1.0.yaml) | Passes `uuid-format` + `schema` (`opentide validate`) |
| [fixtures/valid/rule-2.0.yaml](../fixtures/valid/rule-2.0.yaml) | Passes `uuid-format` and `schema` once a release registers `rule::2.0`; `unknown_schema` before |
| [fixtures/valid/threat-1.0.yaml](../fixtures/valid/threat-1.0.yaml) | Passes `threat::1.0` lists (`impact`, `leverage`) and `list[ThreatActor]` |
| [fixtures/invalid/rule-bad-uuid.yaml](../fixtures/invalid/rule-bad-uuid.yaml) | Fails `uuid-format` (`opentide validate`); checker code `invalid_uuid` |
| [fixtures/invalid/rule-nil-uuid.yaml](../fixtures/invalid/rule-nil-uuid.yaml) | The nil UUID on a rule: fails `uuid-format`; checker code `invalid_uuid` |
| [fixtures/invalid/rule-max-uuid.yaml](../fixtures/invalid/rule-max-uuid.yaml) | The max UUID on a rule: fails `uuid-format`; checker code `invalid_uuid` |
| [fixtures/invalid/rule-v9-uuid.yaml](../fixtures/invalid/rule-v9-uuid.yaml) | A version 9 UUID on a rule: fails `uuid-format`; checker code `invalid_uuid` |
| [fixtures/invalid/objective-v1-uuid.yaml](../fixtures/invalid/objective-v1-uuid.yaml) | A version 1 UUID on an objective: fails `uuid-format`, as only a rule takes versions other than 4; checker code `invalid_uuid` |
| [fixtures/valid/rule-1.1-imported-uuid.yaml](../fixtures/valid/rule-1.1-imported-uuid.yaml) | A version 1 UUID on a rule passes `uuid-format` |
| [fixtures/invalid/rule-unknown-schema.yaml](../fixtures/invalid/rule-unknown-schema.yaml) | Fails `schema` (`opentide validate`); checker code `unknown_schema` |
| [fixtures/cross-object/rule-references-objective.yaml](../fixtures/cross-object/rule-references-objective.yaml) | Passes when sibling objective fixture present |
| [fixtures/deployment/valid/00000000-0000-4000-8003-000000000010.json](../fixtures/deployment/valid/00000000-0000-4000-8003-000000000010.json) | Valid `deployment.state::1.0` shard in writer form |
| [fixtures/deployment/valid/00000000-0000-4000-8003-000000000012.json](../fixtures/deployment/valid/00000000-0000-4000-8003-000000000012.json) | Valid shard whose Sysdig binding is a tuning, in writer form |
| [fixtures/deployment/invalid/rule-with-rule-id-tenant.yaml](../fixtures/deployment/invalid/rule-with-rule-id-tenant.yaml) | Fails `schema` with `external_id_in_rule` |

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.63 | 2026-12-25 | `validate query --live` reports the [slow queries](linting.md#findings-of-a-run-on-a-tenant) it measured. |
| 1.62 | 2026-12-25 | [Lints](#lints) have their own spec, and the severity `advisory`, on which `--strict` does not fail ([linting](linting.md) 1.5, [evasion](evasion.md) 1.0, [RFC 0048](../rfcs/0048-linting.md)). |
| 1.61 | 2026-12-25 | `exclusion_lifetime` checks an entry added or changed, in any part, not only its `expires` ([opentidehq/opentide#5015](https://github.com/opentidehq/opentide/issues/5015)). |
| 1.60 | 2026-12-24 | The advisory `harfanglab_unknown_setting` ([harfanglab-1.0](platforms/harfanglab-1.0.md#advisories) 1.46, [opentidehq/opentide#4824](https://github.com/opentidehq/opentide/issues/4824)). |
| 1.59 | 2026-12-24 | `harfanglab` joins the `--live` allowlist for its Sigma rules ([harfanglab-1.0](platforms/harfanglab-1.0.md#tenant-check-of-a-sigma-rule) 1.45, [opentidehq/opentide#4608](https://github.com/opentidehq/opentide/issues/4608)). |
| 1.58 | 2026-12-24 | Splunk 1.15 ([splunk-1.0](platforms/splunk-1.0.md#frequencies)): the constraint code `splunk_frequency`, which the fixture checker applies, and the advisories `splunk_frequency_uneven` and `splunk_real_time_bounds` ([opentidehq/opentide#4689](https://github.com/opentidehq/opentide/issues/4689), [opentidehq/opentide#4701](https://github.com/opentidehq/opentide/issues/4701)). |
| 1.57 | 2026-12-24 | [Splunk 2.0 blocks](#splunk-20-blocks): four constraint codes and nine advisories of [splunk-2.0](platforms/splunk-2.0.md) 2.5, from rules run on a live Splunk ([opentidehq/opentide#4540](https://github.com/opentidehq/opentide/issues/4540)). |
| 1.56 | 2026-12-24 | `exclusion_adds_alerts`, and `false_positive` in an exclusion ([exclusions](exclusions.md) 1.2). |
| 1.55 | 2026-12-24 | [Language diagnostics](#language-diagnostics): `sigma_unknown_logsource` and `sigma_unknown_field` fail a HarfangLab rule where the tenant is known to refuse the name ([sigma-1.0](languages/sigma-1.0.md) 1.14, [opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)). |
| 1.54 | 2026-12-24 | Sentinel 1.9 ([sentinel-1.0](platforms/sentinel-1.0.md#limits)): the constraint codes `sentinel_entity_mapping_limit` and `sentinel_custom_details_limit`, which the fixture checker applies ([opentidehq/opentide#4693](https://github.com/opentidehq/opentide/issues/4693)). |
| 1.53 | 2026-12-23 | [Exclusions](#exclusions): the sixteen `exclusion_*` codes, and `--strict` never fails on a date ([exclusions](exclusions.md) 1.0, [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.52 | 2026-12-23 | [Requirement bindings](#requirement-bindings-objective20): the codes of `objective::2.0`. The `rule::2.0` codes `rule_signal_duplicate` and `signal_covered_by_objective` are `rule_requirement_duplicate` and `requirement_covered_by_objective`; no release reported the old names ([objective-2.0](objects/objective-2.0.md), [specifications#307](https://github.com/opentidehq/specifications/issues/307)). |
| 1.51 | 2026-12-23 | [Splunk 2.0 blocks](#splunk-20-blocks): the `splunk_*` constraint codes, configuration codes and advisories of [splunk-2.0](platforms/splunk-2.0.md) ([RFC 0030](../rfcs/0030-splunk-2.0-saved-searches.md)). An advisory may be `info`. The fixture checker takes `fixtures/platforms/splunk-2.0-*.yaml` and refuses `fixtures/invalid/rule-splunk-2.0-*.yaml` and `rule-splunk-legacy.yaml`. |
| 1.50 | 2026-12-23 | [Rule document shape](#rule-document-shape-rule20): the codes of [`rule::2.0`](objects/rule-2.0.md), with their fixtures. The fixture checker applies those one document shows; `scripts/test_rfc_0012.py` holds a reference reading of the others ([RFC 0012](../rfcs/0012-rule-document-shape.md), [specifications#24](https://github.com/opentidehq/specifications/issues/24)). |
| 1.49 | 2026-12-23 | A `system: sentinel_one` hunt is checked offline, under the `search` profile of [s1ql-1.0](languages/s1ql-1.0.md) 1.4 ([opentidehq/opentide#4106](https://github.com/opentidehq/opentide/issues/4106)): the 12 codes of a pipeline are listed in [language diagnostics](#language-diagnostics), all errors. A hunt that validated because it was not checked can now fail the `queries` check. No constraint code changes. |
| 1.48 | 2026-12-23 | The S1QL language adds a hint, `s1ql_ocsf_value`, for a literal an OCSF enum attribute cannot hold ([s1ql-1.0](languages/s1ql-1.0.md) 1.3, [opentidehq/opentide#4191](https://github.com/opentidehq/opentide/issues/4191)); it is listed in [language diagnostics](#language-diagnostics). It never fails a run. No constraint code changes. |
| 1.47 | 2026-12-23 | The warning `yara_engine_version` joins [language diagnostics](#language-diagnostics), and `harfanglab_yara_context` takes `process`, `thread`, and `file.pdf` ([yara-1.0](languages/yara-1.0.md#engine-versions) 1.7, [harfanglab-1.0](platforms/harfanglab-1.0.md#yara-profile) 1.26, [opentidehq/opentide#4214](https://github.com/opentidehq/opentide/issues/4214), [opentidehq/opentide#4211](https://github.com/opentidehq/opentide/issues/4211)). [sigma-1.0](languages/sigma-1.0.md) is normative. |
| 1.46 | 2026-12-23 | [Query validation](#query-validation) and [language diagnostics](#language-diagnostics) name CrowdStrike CQL and Carbon Black Cloud Lucene among the languages checked offline, for rules and hunts, as opentide ships them ([specifications#69](https://github.com/opentidehq/specifications/issues/69), [specifications#70](https://github.com/opentidehq/specifications/issues/70)). `--live` is unchanged: `crowdstrike` stays `supported: false`. |
| 1.45 | 2026-12-22 | [Platform setup](#platform-setup): a platform's setup errors that read its rules; the first is HarfangLab's `missing_field` for a tenant with no source, or no source of a kind a rule deploys ([harfanglab-1.0](platforms/harfanglab-1.0.md#tenant-setup) 1.22, [opentidehq/opentide#4371](https://github.com/opentidehq/opentide/issues/4371), [opentidehq/opentide#4258](https://github.com/opentidehq/opentide/pull/4258)). No new code. |
| 1.44 | 2026-12-22 | `harfanglab_yara_os` covers every `meta.os` value ([harfanglab-1.0](platforms/harfanglab-1.0.md#constraints) 1.21, [opentidehq/opentide#4372](https://github.com/opentidehq/opentide/issues/4372)): a value outside `Windows`, `MacOS`, `Linux`, alone or in a list, is refused. The fixture checker refuses `fixtures/invalid/rule-harfanglab-yara-os-unknown.yaml` (`os: 'Windows,Linux'`). No code is added. |
| 1.43 | 2026-12-22 | The advisory `harfanglab_rule_name_duplicate` ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224), [harfanglab-1.0](platforms/harfanglab-1.0.md#advisories) 1.20): the first platform advisory computed over the workspace index rather than one rule, so a scoped run reports it against rules outside the scope. No constraint code is added. |
| 1.42 | 2026-12-22 | The advisory `harfanglab_source_id_deprecated` (warning): a HarfangLab tenant sets the deprecated `source_id` setup key ([harfanglab-1.0](platforms/harfanglab-1.0.md#tenant-setup) 1.16, [RFC 0042](../rfcs/0042-harfanglab-sources-and-yara-ids.md)). It never fails a run. No constraint code is added. |
| 1.41 | 2026-12-22 | HarfangLab 6.3 rule block corrections ([harfanglab-1.0](platforms/harfanglab-1.0.md) 1.14, [RFC 0043](../rfcs/0043-harfanglab-rule-block-corrections.md)): the constraint codes `harfanglab_sigma_name`, `harfanglab_sigma_group_mixed`, `harfanglab_sigma_empty`, `harfanglab_yara_os`, and `harfanglab_yara_score`, with their invalid fixtures, and the advisory `harfanglab_block_not_stable`. Follows 1.39 ([specifications#243](https://github.com/opentidehq/specifications/pull/243)) and 1.40 ([specifications#238](https://github.com/opentidehq/specifications/pull/238)). |
| 1.40 | 2026-12-22 | `uuid-format`: a rule's `metadata.uuid` is a UUID of any version from 1 to 8, never nil or max, so a rule imported with its own id (a version 1 UUID in HarfangLab's stock Sigma rules) is not `invalid_uuid` ([opentidehq/opentide#4225](https://github.com/opentidehq/opentide/issues/4225)). Every other UUID stays UUIDv4. The fixture checker takes `fixtures/valid/rule-1.1-imported-uuid.yaml` and refuses `fixtures/invalid/rule-nil-uuid.yaml`, `rule-max-uuid.yaml`, `rule-v9-uuid.yaml` and `objective-v1-uuid.yaml`. |
| 1.39 | 2026-12-22 | Sigma under the `harfanglab` dialect: `sigma_modifier_unsupported` and a `count()` aggregation (`sigma_aggregation`) are errors, since HarfangLab's tenant refuses them ([sigma-1.0](languages/sigma-1.0.md) 1.3, [opentidehq/opentide#4196](https://github.com/opentidehq/opentide/issues/4196)). No constraint code is added. |
| 1.38 | 2026-12-21 | The Sigma language's `harfanglab` dialect adds an error, `sigma_comparison_decimal`, for a decimal with a comparison modifier ([sigma-1.0](languages/sigma-1.0.md) 1.1, [opentidehq/opentide#4220](https://github.com/opentidehq/opentide/issues/4220)); it is listed in [language diagnostics](#language-diagnostics). No constraint code is added. |
| 1.37 | 2026-12-21 | The S1QL language adds a hint, `s1ql_ocsf_field`, for an OCSF field path ([s1ql-1.0](languages/s1ql-1.0.md) 1.2, [opentidehq/opentide#4141](https://github.com/opentidehq/opentide/issues/4141)); it is listed in [language diagnostics](#language-diagnostics) and never fails a run. No constraint code is added. |
| 1.36 | 2026-12-20 | The S1QL language adds a hint, `s1ql_field_near_miss`, for a field that is a near miss of a catalogued one ([s1ql-1.0](languages/s1ql-1.0.md), [opentidehq/opentide#4133](https://github.com/opentidehq/opentide/issues/4133)); it is listed in [language diagnostics](#language-diagnostics) and never fails a run. No constraint code is added. |
| 1.35 | 2026-12-19 | The Sigma language's diagnostics ([sigma-1.0](languages/sigma-1.0.md), [RFC 0036](../rfcs/0036-sigma-language.md)) join [language diagnostics](#language-diagnostics); a HarfangLab `sigma` block is checked offline under the `harfanglab` dialect, and `validate query` for `harfanglab` no longer reports Sigma as unchecked. No constraint code is added; the fixture checker is unchanged. |
| 1.34 | 2026-12-19 | SentinelOne rule queries are checked offline against [S1QL 2.0](languages/s1ql-1.0.md) (`s1ql_*` diagnostics, `.s1ql` files); a `system: sentinel_one` hunt is PowerQuery and is not checked offline; the `--live` row names the PowerQuery run an approximation of STAR rule creation ([sentinel-one-1.0](platforms/sentinel-one-1.0.md#query-validation), [RFC 0035](../rfcs/0035-sentinelone-s1ql-language.md)). |
| 1.33 | 2026-12-19 | [Signal bindings](#signal-bindings): a UUID comparison folds ASCII case only and never trims, so a reference or binding with blanks around its UUID names nothing ([RFC 0011](../rfcs/0011-signal-reuse.md), [opentide#4071](https://github.com/opentidehq/opentide/issues/4071)). |
| 1.32 | 2026-12-18 | Chaining relations are scoped, `<stage>::<relation>`, with the bare relation an optional shorthand; `preceeds` is a deprecated misspelling of `precedes`, valid with a warning on `threat::1.0` and outside `chaining_relations::2.0` on `threat::1.1`. The fixture checker proves `chaining_relation_unknown` ([RFC 0009](../rfcs/0009-machine-readable-vocabulary-contract.md), [opentide#4073](https://github.com/opentidehq/opentide/issues/4073)). |
| 1.31 | 2026-12-17 | [Splunk search macros](#splunk-search-macros): the `[[macros]]` of `platforms/splunk.toml` are checked as configuration (`splunk_macro_config`, `splunk_macro_tenant`, `splunk_macro_name`, `splunk_macro_args`, `splunk_macro_duplicate`, `splunk_macro_cycle`, `splunk_macro_definition`), and a Splunk rule's macro calls are resolved and expanded (`splunk_macro_call`, `splunk_macro_unknown`, `splunk_macro_arity`, `splunk_macro_not_deployed`, `splunk_macro_not_visible`, `splunk_macro_depth`, `splunk_macro_expansion`). In `full` scope, validation reads `.opentide/states/splunk-macros/*.json` against `splunk.macros.state::1.0` ([splunk-macros-1.0](platforms/splunk-macros-1.0.md); [RFC 0033](../rfcs/0033-splunk-search-macros.md)). |
| 1.30 | 2026-12-13 | [Drift policy](#drift-policy): validation checks `drift.toml` and reports `drift_policy_invalid` ([drift](drift.md) 1.7). |
| 1.29 | 2026-12-13 | [Signal bindings](#signal-bindings): the `objective::1.1` codes, their order, paths and checks ([RFC 0011](../rfcs/0011-signal-reuse.md) accepted). A dangling binding is `invalid_ref` and a repeated signal definition UUID is `duplicate_id`; the draft codes `unresolved_signal` and `duplicate_signal_uuid` are retired before any release used them. [Steps 4 and 5](#schema-check-sub-steps) resolve every reference against the full workspace index in every scope, narrow runs included. |
| 1.28 | 2026-12-13 | Validation checks `backtest.toml` and reports the `backtest_*` codes ([backtest](backtest.md#validation), [RFC 0023](../rfcs/0023-backtesting-and-alert-budgets.md)). |
| 1.27 | 2026-12-11 | In `full` scope, validation reads `.opentide/states/sysdig-falco/*.json` and reports `deployment_state_shape` for a file that breaks `sysdig.falco.state::1.0` (deployment-state 1.16). |
| 1.26 | 2026-12-11 | The `falco::1.0` invalid fixtures of 1.25 are removed with the object family, withdrawn before any release. The Falco definitions file's codes (`sysdig_falco_config`, `sysdig_falco_tenant`, `falco_definition_name`, `falco_append_condition`, `sysdig_falco_duplicate`, `falco_definition_cycle`) are configuration errors, with their TOML fixtures under `fixtures/platforms/sysdig-falco/` ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md)). |
| 1.25 | 2026-12-11 | The `falco::1.0` invalid fixtures are listed with their checker codes (`falco_definition_kind`, `falco_append_condition`, `falco_definition_name`, `falco_definition_platform`), as the object's model and workspace family land (falco-1.0 draft rev. 4, opentidehq/opentide#3513). |
| 1.24 | 2026-12-11 | Datadog 1.2 ([datadog-1.0](platforms/datadog-1.0.md), [RFC 0031](../rfcs/0031-datadog-third-party-sequence-scheduled-rules.md)): the fixture checker applies `datadog_third_party`, `datadog_sequence`, `datadog_schedule`, `datadog_calculated_field`, and the block form of `datadog_rule_reference`, with one invalid fixture each; the `datadog_method_unsupported` fixture is renamed `rule-datadog-method-hardcoded.yaml`, as `sequence` is now a method. The workspace and deploy forms of `datadog_rule_reference` are left to opentide. |
| 1.23 | 2026-12-11 | Microsoft Defender 1.6 ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md)): `microsoft_defender_custom_details_limit` and `microsoft_defender_placeholder_limit` are constraint errors and leave the platform advisories; `microsoft_defender_xdr_schedule` is retired and never reported. The invalid-fixture table lists the four new Defender fixtures and drops `rule-microsoft-defender-registry-key.yaml`. |
| 1.22 | 2026-12-11 | Deployment-state 1.15: the Sysdig deployment-state fixtures `sysdig-tuning-false.json` and `sysdig-tuning-policies.json`, and the valid tuning shard `00000000-0000-4000-8003-000000000012.json`, are listed. |
| 1.21 | 2026-12-11 | Sysdig 1.4 ([sysdig-1.1](platforms/sysdig-1.1.md)): `sysdig_policy_name` is removed, and the fixture checker reports a policy given by name as `sysdig_policy_id`; `rule-sysdig-policy-name.yaml` now expects it. The Sysdig deployment-state fixtures `sysdig-policy-name.json` and the new `sysdig-bare-id.json` (deployment-state 1.14) are listed. |
| 1.20 | 2026-12-10 | Sysdig 1.1 ([sysdig-1.1](platforms/sysdig-1.1.md), [RFC 0028](../rfcs/0028-sysdig-live-tenant-corrections.md)): the fixture checker applies `sysdig_source_unknown` (replacing `sysdig_source`), `sysdig_source_managed_only`, `sysdig_policy_name`, `sysdig_policy_id`, and `sysdig_policy_required`, with one invalid fixture each. |
| 1.19 | 2026-12-10 | Datadog 1.1 ([RFC 0027](../rfcs/0027-datadog-live-tenant-corrections.md)): the language's new codes and changed severities, the constraint `datadog_case_name`, `datadog_condition_mixed` judged per group, and the tag fixture renamed `rule-datadog-tag.yaml`. |
| 1.18 | 2026-12-04 | Datadog Cloud SIEM: `datadog` joins the `--live` allowlist (the rule validation endpoint, and Logs Search for a search); advisories `datadog_condition_mixed` and `datadog_message_template`; the Datadog search syntax diagnostics ([datadog-1.0](platforms/datadog-1.0.md), [RFC 0022](../rfcs/0022-datadog-cloud-siem-platform.md)). The fixture checker applies the Datadog constraint codes. |
| 1.17 | 2026-12-01 | Microsoft Defender advisories `microsoft_defender_impacted_asset_identifier`, `microsoft_defender_custom_details_limit`, and `microsoft_defender_placeholder_limit`, and the checks of a Defender block against its query's output ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md) 1.2). The fixture checker applies `microsoft_defender_entity_identifier`. |
| 1.16 | 2026-11-25 | `microsoft_defender` replaces `defender_for_endpoint` in the `--live` allowlist; advisory `microsoft_defender_no_entities` ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md), [RFC 0021](../rfcs/0021-defender-graph-beta-detection-rules.md)). The fixture checker applies the Microsoft Defender constraint codes. |
| 1.15 | 2026-11-16 | YARA is YARA-X 1.x ([yara-1.0](languages/yara-1.0.md) 1.6, [RFC 0020](../rfcs/0020-yara-x-reference-language.md)): `yara_x_only_syntax` joins the YARA errors and `yara_x_incompatible` leaves the warnings, retired. The fixture checker applies `yara_unknown_module` to `yara.signature`. |
| 1.14 | 2026-11-13 | `exabeam_unknown_value` joins the Exabeam Query Language warnings ([exabeam-1.0](languages/exabeam-1.0.md#diagnostics), version 1.1). |
| 1.13 | 2026-11-12 | `google_secops` joins the `--live` allowlist: `verifyRuleText` compiles the assembled rule without creating it ([google-secops-1.0](platforms/google-secops-1.0.md), [RFC 0019](../rfcs/0019-google-secops-yara-l.md)). YARA-L (`.yaral`) is checked offline ([yara-l-1.0](languages/yara-l-1.0.md)); its codes join [language diagnostics](#language-diagnostics). Advisories `google_secops_risk_score_missing`, `google_secops_rule_id_literal`, and `google_secops_live_frequency_unavailable`. The fixture checker applies five Google SecOps constraint codes and seven YARA-L codes on the block's sections. |
| 1.10 | 2026-11-11 | `graylog` is in the `--live` allowlist through `POST /api/search/validate`, and Graylog queries (Lucene, Graylog dialect) are checked offline ([graylog-1.0](platforms/graylog-1.0.md), [RFC 0017](../rfcs/0017-graylog-platform.md)). Three Graylog advisories, and six Graylog dialect codes for the query. The fixture checker applies nine Graylog constraint codes. |
| 1.11 | 2026-11-11 | `graylog_open_range` joins the Graylog dialect errors ([graylog-1.0](platforms/graylog-1.0.md#query-diagnostics), version 1.1). |
| 1.12 | 2026-11-12 | `exabeam` ([RFC 0018](../rfcs/0018-exabeam-platform.md)) joins the `--live` allowlist for its filters, through Exabeam Search, and is checked offline against the [Exabeam Query Language](languages/exabeam-1.0.md). Advisories `exabeam_outcome_silent` and `exabeam_correlation_window`; the language's diagnostics. The fixture checker applies the Exabeam constraint codes and the language errors the reference checker proves. |
| 1.9 | 2026-11-10 | [Query validation](#query-validation) matches `opentide validate query` as it ships (since opentide 0.19): offline by default with the analysis engine, the `queries` check on its own plus query files; `--live` is the tenant check and its allowlist. HarfangLab and Bitdefender YARA (`.yar`, `.yara`) and the Sysdig Falco condition are checked offline; `--live` stays `supported: false` for `crowdstrike`, `harfanglab`, `sysdig`, and `bitdefender`. Replaces "no offline mode on any platform". |
| 1.8 | 2026-11-10 | `harfanglab_yara_context` accepts any comma-joined list of `file`, `memory`, `file.pe`, `file.elf`, `file.macho` ([harfanglab-1.0](platforms/harfanglab-1.0.md#yara-profile) 1.3). |
| 1.7 | 2026-11-10 | `bitdefender` is excluded from query validation (`supported: false`) and checked offline by `opentide validate` ([bitdefender-1.0](platforms/bitdefender-1.0.md), [RFC 0016](../rfcs/0016-bitdefender-gravityzone-platform.md)). Advisories `bitdefender_registry_full_hive`, `bitdefender_contains_no_wildcard`, and `bitdefender_severity_collapsed`. The fixture checker applies eleven Bitdefender constraint codes. |
| 1.6 | 2026-11-10 | [Language diagnostics](#language-diagnostics): the YARA language's errors and warnings ([yara-1.0](languages/yara-1.0.md), [RFC 0015](../rfcs/0015-yara-language.md)). Advisory `harfanglab_yara_context`. HarfangLab YARA is checked offline by `opentide validate`; `validate query` stays `supported: false`. The fixture checker applies three HarfangLab codes and four YARA codes. |
| 1.5 | 2026-11-03 | [Platform advisories](#platform-advisories): `sysdig_list_self_reference` ([sysdig-1.0](platforms/sysdig-1.0.md#advisories)). |
| 1.5 | 2026-11-02 | `sysdig` is excluded from query validation (`supported: false`); its Falco condition is checked offline by `opentide validate` ([sysdig-1.0](platforms/sysdig-1.0.md#query-validation)). `validate query` has no offline mode on any platform. The fixture checker applies seven Sysdig constraint codes to `configurations.sysdig` blocks. |
| 1.4 | 2026-10-23 | Fixture checker code `search_language` for `response.procedure.searches[].language` ([specifications#58](https://github.com/opentidehq/specifications/issues/58)). |
| 1.4 | 2026-10-23 | [Platform advisories](#platform-advisories): the eight Elastic advisory codes are warnings ([elastic-1.0](platforms/elastic-1.0.md#advisories), [specifications#57](https://github.com/opentidehq/specifications/issues/57)). |
| 1.3 | 2026-10-19 | `elastic` joins query validation, live only through Kibana rule preview and the Elasticsearch checks ([elastic-1.0](platforms/elastic-1.0.md)). The command is `validate query --live` on every platform in the query-validation allowlist; without `--live` it refuses. The fixture checker applies three Elastic constraint codes (`language`, `esql_source`, `suppression_shape`) to `configurations.elastic` blocks. |
| 1.2 | 2026-10-19 | `objective::1.1` signal binding codes ([RFC 0011](../rfcs/0011-signal-reuse.md)). The fixture checker proves `signal_entry_mixed`, `invalid_uuid` on `reuse`, and `binding_requires_1_1`. `unresolved_signal`, `self_signal`, `duplicate_signal`, `duplicate_signal_uuid`, and `signal_tlp` are `opentide validate` against the workspace library. |
| 1.1 | 2026-10-16 | `external_id_in_rule` replaces the generic unknown-key error for legacy external-id keys; full-workspace validation checks every deployment-state shard, orphans included; every `--file` target must match an object; deployment fixture checker codes ([RFC 0010](../rfcs/0010-deployment-external-ids.md)). |
| 1.0 | 2026-09-30 | Fixture checker codes `invalid_reviewed` and `reviewed_not_in_schema` ([RFC 0008](../rfcs/0008-rule-reviewed-date.md)). |
| 1.0 | 2026-09-28 | `sharing-config` checker codes for `[[misp]]` integration blocks. |
| 1.0 | 2026-09-16 | Document specifications-repo fixture checker codes for `threat::1.0` list/`ThreatActor` encoding ([#11](https://github.com/opentidehq/specifications/issues/11), [#12](https://github.com/opentidehq/specifications/issues/12)). |
| 1.0 | 2026-06-25 | Initial spec from opentide `validation/session.py` |
