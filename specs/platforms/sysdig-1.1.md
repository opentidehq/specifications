---
spec: platform-sysdig
version: "1.41"
schema_id: platform::sysdig::1.1
status: normative
supersedes: sysdig-1.0.md
---

# Sysdig Secure (`platform::sysdig::1.1`)

## Summary

`configurations.sysdig` is a Falco rule for Sysdig Secure, whose runtime threat detection runs Falco. Deploy creates it through the Sysdig Secure API as a custom Falco rule (`/api/secure/rules`) and adds it to Sysdig policies (`/api/v2/policies`), which are what make Sysdig run a rule. The policies are named by their integer Sysdig id, on the block or per policy type in the tenant setup.

The detection text is a Falco **condition** ([Falco language](#falco-language)). The author writes the condition, its exceptions, and the macros and lists only this rule uses. Deploy derives the Falco `rule` name, `desc`, `priority`, MITRE `tags`, and a default `output` from the opentide rule, so those are not retyped.

A block either defines a new Falco rule (`condition`) or tunes an existing one (`append_to_rule`): a Falco default rule, or a rule Sysdig manages.

Sysdig assigns every rule an integer id at create time. Deployment state keeps that id, the rule's name, and the ids of the policies deploy recorded for it ([Deployment state](#deployment-state)). Every deploy reconciles the rule's policy membership against that record.

This revision replaces [sysdig-1.0](sysdig-1.0.md), which was written without a tenant. A block that still declares `platform::sysdig::1.0` is read under this revision's rules; the 1.0 shapes it no longer accepts (policy names, `aws_cloudtrail`, a rule in no policy) are refused ([Upgrade from 1.0](#upgrade-from-10)). The corrections, and the live observations behind them, are in [RFC 0028](../../rfcs/0028-sysdig-live-tenant-corrections.md). Shared fields are defined in [platforms](index.md#shared-platform-block). The 1.0 design and its alternatives are in [RFC 0014](../../rfcs/0014-sysdig-falco-platform.md).

## Requirements

Static validation (`opentide validate`) and registry load:

- `status` MUST be present: it picks the deploy strategy, and Falco has no default for it. A block that omits it fails as a missing required field; implementations MAY report the constraint codes only for blocks that set `status`.
- A block MUST set exactly one of a **new rule** or a **tuning**: without `append_to_rule`, `condition` is required and MUST be a non-blank string; with `append_to_rule`, at least one of `condition` and `exceptions` MUST be present.
- A block MUST satisfy every [constraint](#constraints). A violation MUST be reported with its constraint code.
- `source` MUST be a source of the [source registry](#source-registry) that custom rules may use. Any other value fails with `sysdig_source_unknown`; `aws_cloudtrail` carries the fix-it `awscloudtrail`. `observation` fails with `sysdig_source_managed_only`: Sysdig refuses custom rules of that source.
- `policies`, when set, MUST be a non-empty list of distinct positive integers, each a Sysdig policy id. A string (a policy name, as sysdig-1.0 took it), a boolean, or any other item that is not a positive integer fails with `sysdig_policy_id`, and so does an id listed twice. An empty list fails with `sysdig_policy_required`.
- Unknown keys MUST fail, at the block root and inside every object in the field tables.
- Legacy external-id keys (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) at the block root MUST fail with `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)). Registry load drops those keys and passes every other key to the model.
- Field names in `condition`, `macros[].condition`, `output`, and `exceptions[].fields` name Falco fields. A field the [field catalogue](#source-registry) does not have for the block's `source` is an error (`falco_unknown_field`), because Sysdig refuses to create the rule. Two exceptions are warnings, because Sysdig accepts the rule:
  - under `azure_platformlogs`, anywhere in the block, since Sysdig runs no field validator for that source;
  - under `awscloudtrail`, in `output` only, since Sysdig does not validate that source's outputs.

  A source without a public field reference (`observation`, reachable only through a tuning) is a warning, once per block ([Falco language](#falco-language), [Field validation](#field-validation)).
- `condition` and `macros[].condition` SHOULD be checked offline by the analysis engine, as the KQL, SPL, and Lucene blocks are. A Falco syntax error is an error. On Sysdig, the modifiers `anyof`, `allof`, and `oneof` are an error under every source (`falco_modifier_unsupported`), in a condition and in exception `comps` alike. libsinsp parses them, and Sysdig documents them for agentless sources, but Sysdig's validators refuse them. On EU3 on 11 December 2026, `= anyof (...)` was refused with `unexpected token after 'anyof'` by the Linux agent's validator (14.8.2) for `syscall` and `k8s_audit`, and by falcocloud 0.1.5 for `okta` and `awscloudtrail`. `evt.around[N]` takes only `=` (`falco_operator_type`), as libsinsp requires: on the same tenant, `evt.around[1] != 5` was refused and `evt.around[1] = 5` accepted. An `evt.type` value the catalogue does not know is `falco_unknown_event`, whose severity is per platform: a warning under a Sysdig block, because Sysdig's own rules use undocumented event types such as `dns`. Under `source: k8s_audit`, `in`, `intersects`, and `pmatch` followed by a bare word or list name instead of a list in parentheses are an error (`falco_bare_list_operand`): libsinsp accepts `ka.verb in create`, but Sysdig's `k8s_audit` validator refuses it at deploy.
- A bare name in a condition that the block does not define MUST be resolved for each tenant the rule deploys to, in this order ([sysdig-falco-1.0](sysdig-falco-1.0.md#resolution)): the block's own macros and lists; the enabled entries of `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` for that tenant, each base joined with the file's one append to it there, if any; then, when the tenant has a committed [snapshot](#tenant-snapshot), that snapshot only, and without one the bundled Falco default macros and lists. With a snapshot the bundled defaults are not consulted, because a default the tenant does not serve cannot be used on it. The tenants a rule deploys to are those its block's `tenants` names, else every Sysdig tenant of `platforms/sysdig.toml`; a tenant without a snapshot is still one of them. A name the file defines for other tenants only resolves on this tenant through its snapshot, or its bundled defaults; it is `sysdig_falco_not_deployed`, an error naming those tenants, only when no step defines it for a tenant the rule deploys to. An append alone defines no name: a name whose only entries are appends, with no base at any step, is unknown. Any other name that is not found is `falco_unknown_macro` or `falco_unknown_list`: an error when a snapshot is committed, naming each tenant whose snapshot lacks it, and a warning without one. The same holds for `append_to_rule` and `falco_unknown_rule`.
- With a tenant configured, validation MUST resolve each new rule's policies ([Policy resolution](#policy-resolution)) and MUST report `sysdig_policy_required` when the result is empty. A rule whose block sets no `policies` resolves through the tenant's policy types, which only the tenant knows: offline, only a committed snapshot gives them, and without one only the certain case is reported, a tenant that lists no policy at all; deploy resolves it from the tenant's policy list before any write. With a committed snapshot it MUST also report `sysdig_policy_type_mismatch` and `sysdig_policy_managed` offline, and SHOULD report `sysdig_policy_missing`, `sysdig_policy_renamed`, and `sysdig_policy_disabled` as warnings. `opentide validate --live` reads the tenant and reports `sysdig_policy_missing` and `sysdig_rule_name_taken` as errors.

Configuration load:

- `tenants.setup.policies` MUST be an array of `{ id, name, description }` tables, written as one `[[tenants.setup.policies]]` table per policy ([Tenant setup](#tenant-setup)): `id` required, an integer of at least 1, distinct; `name` and `description` optional strings. Any other shape fails with `sysdig_tenant_policies`, the 1.0 list of names (`policies = ["Name", …]`) and the table keyed by policy type of sysdig-1.1 before 1.12 included. Neither is migrated.

Deploy:

- Deploy MUST expand the block's own `macros` and `lists` into the condition before it sends the rule ([Expansion](#expansion)). It MUST NOT create, update, or delete a Falco macro or list on a tenant, except as an entry of `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` ([sysdig-falco-1.0](sysdig-falco-1.0.md#deploy-to-sysdig)), which deploys around the rules ([Lifecycle](#lifecycle)).
- Requests MUST carry `Authorization: Bearer <api_token>`. Deploy MUST NOT call the Sysdig Public (Next-Gen) API for rules: it has no custom Falco rule or policy write.
- Sysdig is state-backed. Deploy MUST follow the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state, storing the Sysdig rule id and the recorded policy ids under `platforms.sysdig.<tenant>` ([Deployment state](#deployment-state)). A rule with no binding MUST be looked up before a create ([Pull-request staging](#pull-request-staging)): listed by its exact name, and adopted only when the custom rule of that name carries its marker tag `opentide_uuid:<uuid>`. Deploy MUST NOT adopt a rule by its name alone, and MUST NOT find a rule by any other listing, by a partial or similar name, or by description.
- Deploy MUST NOT create or delete a Sysdig policy, and MUST address a policy by id only. Before any create it MUST run the [preflight](#preflight).
- A new rule MUST be in at least one policy after deploy: its resolved policies MUST NOT be empty (`sysdig_policy_required`). A tuning is exempt: it never joins a policy.
- **Reconcile.** Every deploy of a rule MUST add it to each desired policy that lacks it, and MUST remove it from each policy that deployment state records and that is no longer desired. Deploy MUST NOT remove the rule from a policy that state does not record, except to delete the rule and, under `DISABLEMENT`, from a desired policy ([Reconcile](#reconcile), [Disable](#disable)).
- A change of the Falco rule name MUST be deployed as a [replacement](#replacement): Sysdig keeps a rule's name on update. In a replacement, the detection MUST never be left in zero policies: the old rule leaves its policies only after every join of the new rule has landed.
- An [unchanged rule](#unchanged-rules) MUST NOT be sent a `PUT`.
- Before it deletes a rule, deploy MUST remove it from every policy whose `ruleNames` holds it ([Delete and prune](#delete-and-prune)).
- Deploy MUST follow the [write safety](#write-safety) rules: read each policy just before its `PUT` and read it back after; check a rule `PUT`'s answer; retry `429` on every method; list policies at most once per tenant run.
- Deploy MUST NOT join a Sysdig-managed policy (`sysdig_policy_managed`): Sysdig-managed policies cannot take custom rules.
- A desired policy that is not enabled on the tenant MUST be reported with the warning `sysdig_policy_disabled`, and deploy MUST still join it: the rule is in the policy, and runs once someone enables the policy.
- When a rule's deploy stops after some of its writes landed, deploy MUST report `sysdig_deploy_partial`, listing the steps that ran and those that did not, and the next deploy MUST finish them.
- Deploy MUST NOT write to the rule file.

Query validation:

- `opentide validate query --platform sysdig --live` MUST report `supported: false`. Sysdig Secure has no dry run or preview for a rule: `?dryRun=true` on create still creates it. The offline engine check is part of `opentide validate`, and of `validate query` without `--live` ([Query validation](#query-validation)).

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `condition` | string | conditional | — | Falco condition. Required for a new rule. With `append_to_rule`, the text appended to the tuned rule's condition, usually starting with `and not`. Multiline in YAML; deploy joins lines with single spaces. |
| `append_to_rule` | string | optional | null | Name of an existing Falco or Sysdig rule this block tunes. Turns the block into a [tuning](#tuning-an-existing-rule). |
| `source` | string | optional | `syscall` | Falco event source from the [source registry](#source-registry): `syscall`, `awscloudtrail`, `azure_platformlogs`, `azure_entra`, `gcp_auditlog`, `k8s_audit`, `okta`, `github`, `windows`, or `guardduty`. `observation` is in the registry but managed-only. |
| `output` | string | optional | [derived](#output) | Falco output template, with `%field` references. |
| `priority` | string | optional | [derived](#priority) | Falco priority: `EMERGENCY`, `ALERT`, `CRITICAL`, `ERROR`, `WARNING`, `NOTICE`, `INFORMATIONAL`, or `DEBUG`. Compared case-insensitively; `INFO` is accepted for `INFORMATIONAL`. |
| `tags` | list[string] | optional | null | Extra Falco tags. Deploy adds the [derived tags](#tags). |
| `exceptions` | list[SysdigException] | optional | null | Falco exceptions ([`exceptions[]`](#exceptions-sysdigexception)). |
| `macros` | list[SysdigMacro] | optional | null | Macros only this rule uses, expanded at deploy ([`macros[]`](#macros-sysdigmacro)). |
| `lists` | list[SysdigList] | optional | null | Lists only this rule uses, expanded at deploy ([`lists[]`](#lists-sysdiglist)). |
| `policies` | list[integer] | optional | the tenant's policies for the source's type | Sysdig policy ids the rule joins, on every tenant the block deploys to. Non-empty, distinct, each a positive integer. Replaces the tenant's list for this rule ([Policy resolution](#policy-resolution)). Editors write the policy name as a trailing YAML comment (`- 101  # opentide runtime detections`). |
| `minimum_engine_version` | integer | optional | null | Minimum Falco engine version the rule needs, as Sysdig counts it (a non-negative integer). Sent as `details.minimumEngineVersion`; omitted when unset. |

The shared `name` is the Falco rule name. Empty means the opentide rule `name`. It is ignored with `append_to_rule`, which names the rule instead. Sysdig rule names are unique across the tenant, Sysdig's own rules included, for every rule that is not a tuning ([Preflight](#preflight)).

### `exceptions[]` (SysdigException)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Exception name. Names SHOULD be unique in the block: Falco warns on a repeated name (`LOAD_EXCEPTION_NAME_NOT_UNIQUE`) and the engine reports it as a warning. |
| `fields` | string or list[string] | yes | — | One Falco field (the single-field form) or a list of fields (the tuple form). |
| `comps` | string or list[string] | optional | see below | Comparison operators, leading and trailing blanks ignored. Tuple form: a list aligned with `fields`, each a Falco operator or, in Falco only, a modified operator; default `=` for each field. Single-field form: `in`, `pmatch`, `intersects`, or, in Falco only, a modified operator (`startswith oneof`): Sysdig parses no modifier (`falco_modifier_unsupported`); default `in`. |
| `values` | list | optional | `[]` | Tuple form: a list of rows, each a list aligned with `fields`. An item is a value or a list of values; a single value under a list comparison (`in`, `pmatch`, `intersects`, or a modified operator) is one value list, or the name of a list. Single-field form: a flat list of values. |

Falco compiles each exception into the condition, `(<condition>) and not (<exception>) …`, before it expands lists, so the [Expansion](#expansion) of the block's lists applies to exception values too.

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** native.
- **Target:** the rule's Falco `exceptions`: one per entry, after the block's, named `opentide_<name>` (`-` written `_`), with `fields`, `comps` and `values`. A list in `is` or `cidr` is one row per value, the cartesian product when an entry has several. Beside an entry that applies, a block's own exception MUST NOT have a name that starts with `opentide_` (`exclusion_duplicate`, on `exceptions`). In a [tuning](#tuning-an-existing-rule) they are appended with the block's.
- **Operators:** by the type of the field, in the table below. **Text without case:** Falco has no comparison for `is`, `starts_with` or `ends_with` that ignores case and that Sysdig shows in use, so each is a `glob` that spells every ASCII letter in both cases (`[bB][uU]`), with `*` after it, before it, or, for `contains`, on both sides. A `*`, a `?` or a `[` of the value is written in brackets (`[*]`), and a `\` twice. Such a pattern also never holds the name of a list, which Falco would replace inside quotes too ([Expansion](#expansion)).

| Field type | Operators | Written as |
|------------|-----------|------------|
| Text (`CHARBUF`, `FSPATH`, `FSRELPATH`) | `is`, `contains`, `starts_with`, `ends_with` | `glob`, as above; `is` where no value has a letter with two cases is `=`. A whole number or a boolean in `is` is its text; a number with a fraction is refused, since an unquoted `1.10` reads as 1.1 |
| `evt.type` of a `syscall` rule, or of a tuning whose source is not known | `is`, with names of events Falco knows | `=`, in lower case. Falco looks up every value of this field in its table of events, whatever the operator, and refuses the rule for a pattern |
| Number | `is`, with integers the type can hold | `=`. Falco keeps only the bits that fit, so `fd.sport = 65979` would match port 443: a number outside the type is refused, and so is one with a fraction |
| Boolean | `is`, with `true` or `false` | `=` |
| IP address (`fd.sip`) | `is`, with a valid address, not an IPv4 one written as IPv6 (`::ffff:10.0.0.1`), which Falco does not read | `=` |
| Network (`fd.net`, `fd.cnet`, `fd.snet`, `fd.lnet`, `fd.rnet`) | `cidr` | `=` |

- **Refused** (`exclusion_operator_unsupported`), beside every pair the table leaves out:
  - a comparison on a list or on a byte buffer;
  - a letter with two cases outside a to z: Falco compares bytes, and `[éÉ]` also matches `è`;
  - `is` with a letter, `starts_with` and `ends_with` on a `windows` rule: `glob` there is the `PathMatchSpec` of Windows, which reads `[bB]` as four characters. `contains` is `icontains`, with the value in capitals and in quotes, so that no word of it is a list's name;
  - the same on a [tuning](#tuning-an-existing-rule) whose event source is not known (**Source of a tuning**, below), since it may be `windows`. `contains` is `icontains` there too, written the same way, and the message SHOULD say that `opentide sync sysdig` writes the tenant's rules;
  - an `icontains` value in which Falco would still replace the name of one of the block's or its own default lists ([Expansion](#expansion), step 2), which takes a list named in capitals. One that only the tenant knows is not seen.
- **Source of a tuning:** the block's `source` when it has one. Else, for each tenant, the `source` its [snapshot](#tenant-snapshot) (`rules.json`) gives the rule that `append_to_rule` names, and where opentide has no field list of that source (`observation`, or one the [registry](#source-registry) lacks), it is not known. Else, with no snapshot of the tenant or one that lacks the rule, the source of the Falco default rule of that name. Else it is not known. An entry MUST be compiled with the source of the tenant it is sent to, so one entry can compile for one tenant and be refused for another. A snapshot that cannot be read counts as none. A compile for no tenant (a dry run without one) takes a source some tenant's snapshot gives, and not `windows` where they differ.
- **A source that changes:** a run that deploys what its change touched MUST also deploy, on the tenant, each tuning with an applicable entry whose source there differs between the two ends of the change, as it does for [`exclusions.toml`](../exclusions.md#applying-at-deploy). Before it writes a tuning with a `glob` exclusion, deploy MUST read the rules of the name (`GET /api/secure/rules/groups?name=<name>`) and fail the rule (`exclusion_operator_unsupported`) when the tuned one is a `windows` rule: the snapshot is out of date, and the exclusion would exclude nothing.
- **Fields:** a field that is not one of the rule's event source is `exclusion_field`. On a source whose fields Sysdig does not check, a field the catalogue lacks is a text.
- **Quoting:** an `icontains` value and a text under `=` are in double quotes, with `\` and `"` escaped by `\`. A `glob` of the letters a to z in either case, digits and `_ - . / : * [ ] \` that does not start with `-` is written as it is. Any other is in the same quotes. Numbers, booleans, addresses, networks and names of events are bare.
- **Evidence:** a capture replayed on Falco 0.45.2 and on 0.40.0 gave the forms of the table, with values that must match and values that must not. On 0.40.0 `fd.name` loses the bytes outside ASCII, so a value that has some excludes nothing there. Sysdig's own managed rules, read from its API on 2026-12-25, use `glob` (with bracket classes) and `icontains` in the exceptions of `syscall` rules, and `icontains` in those of `windows` rules; none uses `iglob`, which this section therefore does not. **Not proven:** no managed rule has a `glob` exception on an agentless source (`awscloudtrail`, `okta` and the others), and none was run on a Sysdig agent for this section. Sysdig checks a rule when it is created, so a comparison it does not take fails the deploy.
- **Rule body:** exceptions are part of the rule Sysdig stores. A rule write replaces the whole rule, so an exception added in the console is removed by the next deploy, as it is today.
- **Missing fields:** a comparison on a field with no value is false, so the event stays.
- **`raw`:** unsupported: an exception is a structure.
- **Goldens:** [sysdig.yaml](../../fixtures/exclusions/compiled/sysdig.yaml).

### `macros[]` (SysdigMacro)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | Macro name, matching `^[A-Za-z_][A-Za-z0-9_]*$`. |
| `condition` | string | yes | — | Falco condition. It may reference other macros and lists of this block. |

### `lists[]` (SysdigList)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | — | List name, matching `^[A-Za-z_][A-Za-z0-9_]*$`. |
| `items` | list[string or number] | yes | — | List items. An item may name another list of this block. |

### Source registry

A Sysdig policy has a **type**, and a policy runs only rules of the sources its type holds. The registry is closed: these eleven sources are the ones Sysdig's own rules use, and each joins exactly one policy type.

| `source` | Policy type | Custom rules | Field reference | Default output |
|----------|-------------|--------------|-----------------|----------------|
| `syscall` | `falco` | yes | libsinsp's syscall fields (`proc.`, `evt.`, `fd.`, `container.`, `k8s.`, …); `eventSource=syscall` (302 fields) | [syscall](#output) |
| `observation` | `falco` | **no**: managed-only | none public (`obs.occurs[…]`, `obs.link[…]`) | — |
| `awscloudtrail` | `awscloudtrail` | yes | Sysdig `aws-cloudtrail/`: `ct.`, `s3.`, `ec2.`, `ecr.`, `iam.`; `eventSource=awscloudtrail` (96 entries, 94 distinct names: `iam.role` and `iam.policy` are served twice) | [awscloudtrail](#output) |
| `azure_platformlogs` | `azure_platformlogs` | yes | Sysdig `azure/`: `azure.`, with `jevt.value[/ptr]`; `eventSource=azure_platformlogs` (5; the docs page lists 17) | the rule name |
| `azure_entra` | `azure_entra` | yes | Sysdig `entra/`: `entra.`; `eventSource=azure_entra` (96) | the rule name |
| `gcp_auditlog` | `gcp_auditlog` | yes | Sysdig `gcp-audit/`: `gcp.`; `eventSource=gcp_auditlog` (6; the docs page lists 25) | the rule name |
| `k8s_audit` | `k8s_audit` | yes | Sysdig `kube-audit/`: `ka.`; `eventSource=k8s_audit` (81; no `k8s.` field) | [k8s_audit](#output) |
| `okta` | `okta` | yes | Sysdig `okta/`: `okta.`; `eventSource=okta` (70) | the rule name |
| `github` | `github` | yes | Sysdig `github/`: `github.`; `eventSource=github` (41) | the rule name |
| `windows` | `windows` | yes, validated by the Windows agent | `eventSource=windows` (154) | the rule name |
| `guardduty` | `guardduty` | yes | Sysdig `guardduty/`: `guardduty.`; `eventSource=guardduty` (105) | the rule name |

Every agentless source also takes the JSON classes `json.` and `jevt.`. The ten `aws.` fields are served only for `aws_cloudtrail`, a source Sysdig never runs, so no source of the registry has them. A field list served with a name twice counts that name once.

*Field reference* names the page of Sysdig's [Falco Reference Library](https://docs.sysdig.com/en/sysdig-secure/falco-reference-library/) for the source, and the `eventSource` value of the tenant's field reference, `GET /api/settings/falco/filters?eventSource=<source>`, which answers each field's `name`, `description`, `type`, `operators`, and `modifierOperators` (field counts on 10 December 2026). The field catalogue the engine checks a block against offline is generated from that reference and from the docs pages, dated, into opentide's bundled `data/catalogs/sysdig/`, one file per source; a snapshot adds no fields. The tenant serves only 5 fields for `azure_platformlogs` and 6 for `gcp_auditlog` (10 December 2026), so the docs pages fill those two (17 and 25 fields). An unknown `eventSource` answers the union of every source's fields (1,023), so the generator MUST NOT use it for a source outside the registry. The same reference gives each field's `modifierOperators`, from which the engine checks `anyof`, `allof`, and `oneof` ([Falco language](#falco-language)).

`observation` rules are Sysdig's: Sysdig refuses to create or update a custom one (`400`), so a block with `source: observation` fails with `sysdig_source_managed_only`. Only Sysdig-managed policies hold them.

The policy types `awscloudtrail_stateful` (AWS Behavioral Analytics, stateful rules of `/api/policies/v3/statefulRules`) and `malware` (hashes and YARA) hold no Falco rule: no source joins them, and a policy of either type is never a valid target. The other types Sysdig's provider names (`drift`, `machine_learning`, `aws_machine_learning`) are not Falco either.

`aws_cloudtrail`, the source name of the upstream Falco plugin and of sysdig-1.0, is refused with `sysdig_source_unknown` and the fix-it `awscloudtrail`: Sysdig accepts a rule with that source, never validates or runs it, and hides it from its rule listings.

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code:

| Code | Constraint |
|------|------------|
| `sysdig_rule_shape` | Without `append_to_rule`, `condition` is a non-blank string. With `append_to_rule`, `append_to_rule` is a non-blank string and at least one of `condition` and `exceptions` is present and non-empty. |
| `sysdig_tuning_keys` | With `append_to_rule`, `output`, `priority`, `policies`, `source`, and `name` MUST NOT be set. A tuning inherits them from the tuned rule. |
| `sysdig_priority` | `priority` is one of the eight Falco priorities or `INFO`, compared case-insensitively. |
| `sysdig_source_unknown` | `source` is one of the eleven sources of the [source registry](#source-registry). `aws_cloudtrail` carries the fix-it `awscloudtrail`. |
| `sysdig_source_managed_only` | `source` is not `observation`, which only Sysdig-managed rules may use. |
| `sysdig_policy_id` | Every item of `policies` is an integer of at least 1 (not a boolean, and not a string: a policy is named by its Sysdig id, never by its name), and no id appears twice. |
| `sysdig_policy_required` | `policies`, when set, is not empty. With a tenant configured, a new rule's resolved policies are not empty ([Policy resolution](#policy-resolution)): offline when the tenant lists no policy at all, or from a committed snapshot when the block sets no `policies`, and at deploy before any write. |
| `sysdig_exception_shape` | The checks Falco's rule loader makes (`validate_exception_info`, `build_rule_exception_infos`). An exception has a non-empty `name`. Tuple form: `fields` is a non-empty list of strings, `comps` (when set) is a list of the same length, each comparison a [Falco operator](#operators) or a modified operator, and every row of `values` is a list of the same length as `fields`. Single-field form: `comps` (when set) is a string, `in`, `pmatch`, `intersects`, or a modified operator, and `values` is a flat list of scalars. |
| `sysdig_definition_name` | Every macro and list `name` matches `^[A-Za-z_][A-Za-z0-9_]*$` and is not a Falco operator or keyword (`and`, `or`, `not`, `in`, `exists`, `val`, and the operators). |
| `sysdig_definition_duplicate` | A name is defined at most once across the block's `macros` and `lists`. |
| `sysdig_definition_order` | Falco's definition-before-use for macros: a macro condition names only block macros defined before it, never itself or a later one. Falco refuses such a macro (`Undefined macro`), and on Sysdig the name would fall through to a tenant macro. A macro may use any block list: Falco resolves every list before it compiles the macros. Lists have no ordering constraint ([Expansion](#expansion)). |
| `sysdig_list_in_value` | A block list name appears in an exception value where Falco's expansion would not produce a value list: inside a longer value, or as a single value under a comparison that is not a list comparison. |

### Tuning an existing rule

With `append_to_rule`, the block appends its `condition` and `exceptions` to an existing rule: a Falco default rule, or a rule Sysdig manages. Sysdig stores the tuning as a rule of its own (`details.append: true`) under the tuned rule's name, with an id of its own that deployment state keeps. A tuning sets no `output`, `priority`, `policies`, `source`, or `name` (`sysdig_tuning_keys`), joins no policy, and is deleted rather than disabled.

### Falco language

The condition is a Falco filter expression, as libsinsp parses and compiles it (`falcosecurity/libs`, `userspace/libsinsp/filter/parser.h` and the filter compiler), inside Falco's rule loader (`falcosecurity/falco`, `userspace/engine`). This section is the contract; [docs/FALCO.md](https://github.com/opentidehq/language-server/blob/main/docs/FALCO.md) in the language server maps each element to the libsinsp source and the test that proves it.

#### Grammar

| Element | Syntax |
|---------|--------|
| Boolean | `or` binds weaker than `and`; `not` is a prefix, repeatable, and `not(…)` needs no blank. `and(`/`or(` need no blank before a parenthesis. Parentheses group. |
| Check | `<field> <condition>`, `<transformer>(…) <condition>`, a bare identifier (a macro), or `( <expr> )` |
| Field | `<class>.<name>` (`[a-zA-Z][a-zA-Z0-9_]*` parts joined by `.`), with an optional argument `[<arg>]`: a quoted string or bare text without blanks, brackets, or quotes (`proc.aname[2]`, `proc.env[HOME]`, `json.value[/spec/x]`). Dotted arguments are part of the name for fields that take them (`evt.arg.flags`). |
| Values | A bare string (no blanks, `(`, `)`, `,`, `=`, quotes), a single- or double-quoted string with backslash escapes, a decimal number with optional sign, fraction, and exponent, or a hex number (`0x1f`) |
| Value list | `( v1, v2, … )`, possibly empty, or the name of a list. Under `k8s_audit` on Sysdig, only the parenthesised form (`falco_bare_list_operand`) |
| Right-hand field | `val(<field>)`, or a transformer, compared against the left-hand field |

#### Operators

| Kind | Operators |
|------|-----------|
| Unary | `exists` |
| Numeric | `<`, `<=`, `>`, `>=` |
| String | `=`, `==`, `!=`, `contains`, `icontains`, `bcontains`, `startswith`, `bstartswith`, `endswith`, `glob`, `iglob`, `regex` |
| List | `in`, `intersects`, `pmatch` |
| Modifier | `oneof`, `anyof`, `allof`, after `=`, `==`, `!=`, `contains`, `icontains`, `bcontains`, `startswith`, `bstartswith`, `endswith`, `glob`, `iglob`, or `regex`, before a value list: `ct.name startswith anyof (Put, Delete)`. On Sysdig, no source accepts them (`falco_modifier_unsupported`) |

Word operators need a blank after them; symbols do not.

#### Transformers

`tolower`, `toupper`, `b64`, `basename`, `len`, `join`, `concat`, and `getopt`, nestable, with the argument kinds and counts libsinsp accepts (`join` and `concat` take several arguments, including value lists), and an optional `[<arg>]` after the closing parenthesis. `val(<field>)` names a field on the right-hand side.

#### Compile checks

The engine reports as an **error** what libsinsp or Falco refuse to load: a syntax error; an unknown field of a known source; a field argument that is missing, not allowed, or of the wrong kind (index or key); an operator the field's type does not accept, or any operator but `=` after `evt.around[N]`; a value its type cannot parse (numbers, booleans, IP addresses and CIDR networks, hex strings for `bcontains` and `bstartswith`, regular expressions for `regex`); a transformer applied to a type it does not take, or with the wrong arguments (`getopt` needs a list field); a right-hand field (`val()`) the left-hand field cannot be compared with; an unknown event name in `evt.type`; an empty condition; a tuning condition that does not start with `and` or `or`; and an invalid output template.

It reports as a **warning** what depends on the tenant or agent: a `source` the catalogue does not cover; a tuning of a rule that is not a Falco default rule (Falco refuses it, but Sysdig manages rules of its own); a bare name that is neither a block macro or list nor a Falco default macro or list (a Sysdig-managed macro may define it); a deprecated field; libsinsp's compile warnings; a condition that matches too many event types (`LOAD_NO_EVTTYPE`, which Sysdig also returns on create); syntax that needs a newer libsinsp than older agents ship; and a repeated exception name. A tuning is checked on the combined condition: the tuned default rule's condition, then the appended text and exceptions.

The engine's verdicts are checked against real Falco (`falco --validate`, the `falcosecurity/falco` image) by the language server's Falco oracle. The two intended differences are a macro or list Falco does not define and a tuning of a rule Falco does not ship: Falco refuses both, the engine warns, because a Sysdig tenant may define them.

The field catalogue per `source` is the [source registry](#source-registry)'s: libsinsp's own field tables for `syscall`, and the plugins' field tables for `awscloudtrail`, `k8s_audit`, `gcp_auditlog`, `okta`, and `github`, with `k8smeta` and the container plugin for `syscall`. Exception `fields` and `output` `%field` references are checked against the same catalogue.

#### Field validation

Whether Sysdig refuses a field it does not serve depends on the source and on where the field is. The engine follows it (EU3, 11 December 2026):

| `source` | Unknown field in a condition, macro, or exception | Unknown field in `output` |
|----------|---------------------------------------------------|---------------------------|
| `azure_platformlogs` | warning: Sysdig runs no field validator for the source | warning: Sysdig accepted `%azure.notafield` |
| `awscloudtrail` | error | warning: Sysdig does not validate the source's outputs, and accepted `%ct.time` |
| any other | error | error: Sysdig validates outputs, and refused an unserved `%field` with `invalid formatting token` under `k8s_audit` and `okta` |

The code is `falco_unknown_field` in every case; only its level changes.

Editors get the same diagnostics, plus highlighting, hover, and completion, through the language server.

### Expansion

Before a rule is sent, deploy replaces the block's own macros and lists with their definitions, by Falco's rule-loader algorithm (`rule_loader_compiler.cpp`), so the condition Sysdig receives parses to the expression Falco would compile had the definitions been loaded on the tenant:

1. **Lists, flattened.** In block order, an item that names an earlier block list is replaced by that list's items. An item that names a later block list, or its own list, stays as written for now.
2. **Lists in the condition and in each macro condition** (Falco's `resolve_list`). For each block list in block order, every occurrence of its name with a delimiter on each side (the start or end of the text, a blank, `(`, `)`, `,`, or `=`) is replaced: the name and the blanks around it become `" " + items + " "`, where items are joined by `, ` and an item that contains a space and does not start with a quote is wrapped in double quotes. When the list is empty, one comma next to it is removed. This applies inside quoted strings as well, as Falco does. Because every list is applied in turn, a name left by step 1 for a later list is expanded when that list's turn comes, so a list may name a later list. A name a list's own items brought back is not expanded again: a list naming itself leaves its own name as a literal value (`sysdig_list_self_reference`).
3. **Lists in exception values.** Falco compiles exceptions into the condition before step 2, so the same pass applies: for each block list in block order, a value, or a member of a value list, equal to its name is replaced by its items (spliced into a value list, or, as a single value under a list comparison, made the value list), and the items just inserted are not scanned again for that list. Any other occurrence of a block list name in a value is `sysdig_list_in_value`.
4. **Macros.** A bare identifier in a condition position (a check, not a value) that names a block macro becomes `(` + the macro's expanded condition + `)`. A macro condition sees every block list and the block macros defined before it.
5. Names the block does not define are left as written and resolve on the tenant: Falco's default macros and lists, or the ones Sysdig manages.

Each rule therefore owns exactly one remote object. Falco macros and lists are global to a ruleset: two rules that defined the same name would overwrite each other on the tenant, so a block's definitions never leave it.

### Output

When `output` is omitted, deploy writes the rule name, then the fields for the `source`:

| `source` | Default output after the rule name |
|----------|------------------------------------|
| `syscall` | ` \| evt_type=%evt.type user=%user.name user_uid=%user.uid process=%proc.name proc_exepath=%proc.exepath parent=%proc.pname command=%proc.cmdline terminal=%proc.tty container_id=%container.id container_name=%container.name image=%container.image.repository` |
| `k8s_audit` | ` \| user=%ka.user.name verb=%ka.verb uri=%ka.uri resource=%ka.target.resource namespace=%ka.target.namespace name=%ka.target.name response=%ka.response.code` |
| `awscloudtrail` | ` \| user=%ct.user region=%ct.region event=%ct.name source_ip=%ct.srcip account=%ct.user.accountid` |
| any other | nothing: the output is the rule name |

Deploy joins the lines of an authored `output` with single spaces.

### Priority

When `priority` is omitted, it is derived from `response.alert_severity`:

| `response.alert_severity` | Falco priority | Sysdig API `priority` |
|---------------------------|----------------|-----------------------|
| `Critical` | `CRITICAL` | `critical` |
| `High` | `ERROR` | `error` |
| `Medium` | `WARNING` | `warning` |
| `Low` | `NOTICE` | `notice` |
| `Informational` | `INFORMATIONAL` | `info` |

When `response` is missing, deploy uses `WARNING`. An authored priority is sent to the API in lower case, with `INFORMATIONAL` as `info`. Sysdig answers a rule `GET` with the priority in upper case; the [write check](#write-safety) compares priorities case-insensitively.

### Tags

Deploy writes the union of, in this order and without duplicates:

1. The block `tags`.
2. Each ATT&CK technique id of the rule (`T1059.004`): the rule's `techniques` plus the techniques inherited through `detection_model`, the same union Elastic uses ([elastic-1.0](elastic-1.0.md#attck)). Then a `mitre_<tactic>` tag for each tactic of those techniques, from the tactic table of [elastic-1.0](elastic-1.0.md#attck), lower-cased with spaces and hyphens as underscores (`mitre_execution`, `mitre_privilege_escalation`). This is the Falco default rules' convention. A technique that is not Enterprise ATT&CK adds its id and no tactic.
3. A maturity tag from the block's status strategy: `maturity_stable` for `RELEASE` and `UNIVERSAL`, `maturity_incubating` for `PREVIEW`, otherwise `maturity_sandbox`.
4. The tenant `tags`.
5. The marker `opentide_uuid:<uuid>`, the rule's lowercase canonical `metadata.uuid` ([Pull-request staging](#pull-request-staging)). It is last, so a block or tenant tag cannot move it, and deploy writes it even when the block sets `tags`.

A tuning gets no derived tags and no marker: Falco does not append tags to an existing rule, and a tuning is sent with `tags: []`.

### Tenant setup

```toml
[platform]
enabled = true
name = "Sysdig Secure"
description = "Falco rules for Sysdig Secure runtime threat detection."

[[tenants]]
name = "sysdig-eu3"
description = "Sysdig Secure SaaS, EU3"
strategies = ["PREVIEW", "RELEASE"]
[tenants.setup]
ssl = true
url = "https://app.eu3.sysdig.com"
api_token = "$SYSDIG_SECURE_API_TOKEN"
tags = ["managed_by_opentide"]

[[tenants.setup.policies]]
id = 101
name = "opentide runtime detections"
description = "Custom Falco rules for workloads and hosts."

[[tenants.setup.policies]]
id = 102
name = "opentide AWS detections"
```

The same file holds the organisation's Falco macros and lists for its tenants, as top-level `[[macros]]` and `[[lists]]` tables ([sysdig-falco-1.0](sysdig-falco-1.0.md#file)). A separate `platforms/sysdig-falco.toml` is refused with `sysdig_falco_file_moved` and never read.

| `tenants.setup` field | Type | Required | Default | Meaning |
|-----------------------|------|----------|---------|---------|
| `url` | string | yes | — | Sysdig Secure base URL for the account's region: `https://secure.sysdig.com` (US East), `https://us2.app.sysdig.com`, `https://us4.app.sysdig.com`, `https://eu1.app.sysdig.com`, `https://app.eu3.sysdig.com`, `https://app.au1.sysdig.com`, `https://app.me2.sysdig.com`, or an on-premises URL. |
| `api_token` | string | yes | — | Sysdig Secure API token. MUST be a `$ENV` reference. |
| `policies` | array of tables | no | empty | The tenant's policies for opentide's rules, one `[[tenants.setup.policies]]` table each: `id`, a Sysdig policy id, an integer of at least 1, distinct in the array (required); `name`, a label for readers (optional); `description`, a note for readers (optional). A new rule whose block sets no `policies` joins those of them whose type, read from the tenant, is the policy type its source joins ([Policy resolution](#policy-resolution)). |
| `tags` | list[string] | no | `[]` | Tags added to every rule deployed to this tenant. |
| `ssl` | bool | yes | — | Shared tenant setup (TLS verification). |

A tenant without `url` or `api_token` fails configuration load, and so does an unknown setup key. In `policies`, any shape other than an array of tables, an entry without an integer `id` of at least 1, a `name` or `description` that is not a string, a key other than `id`, `name`, and `description`, or an id repeated in the array fails with `sysdig_tenant_policies`. So do the 1.0 list of names and the table keyed by policy type that sysdig-1.1 took before 1.12 (`[tenants.setup.policies]` with `falco = [...]`): neither is migrated. The inline form, `policies = [{ id = 101, name = "…" }]`, is the same TOML and is accepted; examples use the array of tables.

`name` and `description` are for readers of the file. Deploy addresses the policy by `id` only, and never compares `description`. When the tenant's name for the policy differs from the `name` label, deploy and `opentide doctor --live` report the warning `sysdig_policy_renamed` and carry on. When the policy is not enabled on the tenant, they report the warning `sysdig_policy_disabled` and carry on: a rule that joins it does not run until the policy is enabled.

The API token needs a Sysdig Secure role that can read and write custom rules and edit runtime policies (in the default roles, Advanced User or Admin on the team that owns the policies). Requests go to `<url>/api/...` with `Authorization: Bearer <api_token>`.

`opentide doctor --live` checks the tenant without writing: `GET /api/v2/policies` answers `200`, and each policy of the tenant setup exists, is not Sysdig-managed, carries its label's name, and is enabled (`sysdig_policy_disabled`, warning).

### Policy resolution

A new rule's **desired policies** on a tenant are:

1. the block's `policies`, when set;
2. otherwise, the ids in `tenants.setup.policies` whose type on the tenant is the policy type of the block's `source` in the [source registry](#source-registry). The type is read from the tenant: from the run's policy list at deploy, and offline from the committed snapshot's `policies.json`. A listed policy of another type is not joined by that rule, and is no error. A listed policy the tenant does not hold (`sysdig_policy_missing`), or that Sysdig manages (`sysdig_policy_managed`), is a fault of the tenant setup, not of the rule: it is reported once per tenant, never per rule ([Tenant policy checks](#tenant-policy-checks));
3. otherwise, none, which is `sysdig_policy_required`: at deploy before any write. Offline it is certain without a snapshot when the tenant lists no policy at all; matching types needs the snapshot.

The block's list replaces the tenant's; the two are not merged. A tuning has no desired policies.

Block `policies` are ids, and an id names one policy on one tenant. A block that deploys to several tenants either sets no `policies` (and each tenant's setup supplies its own) or limits itself to one tenant with the shared `tenants` key.

Editors complete a policy by name from the [snapshot](#tenant-snapshot), offering only policies of the type the block's source joins, and insert the id with the name as a trailing comment.

### Tenant snapshot

`opentide sync sysdig [--tenant <name>] [--check]` writes a read-only snapshot of each Sysdig tenant to `.opentide/catalogs/sysdig/<tenant>/`, to be committed. Only `sync` writes it; validate and deploy read it. `--check` writes nothing and fails when the committed snapshot differs from the tenant.

| File | Content | Source |
|------|---------|--------|
| `meta.json` | `tenant`, `url` (without credentials), and `taken` (UTC, RFC 3339): when a sync last changed one of the other files or the tenant's name or URL | — |
| `policies.json` | Per policy: `id`, `name`, `type`, `managed`, `enabled`, sorted by `id` | `GET /api/v2/policies` |
| `rules.json` | Per rule name: `name`, `source` (`syscall` when absent), `ids` (every rule of that name), and `tunings` (the ids among them with `details.append: true`), sorted by `name` | `GET /api/secure/rules/summaries`, then `groups?name=` |
| `macros.json` | Per macro name: `name`; `condition`, the entries' conditions joined base first; `ids`, every entry of the name; `appends`, the ids among them with `append: true`; and `managed`, the ids among them whose `origin` is `Sysdig`; and `entries`, each entry's `id` and own `condition`, by ascending id. Sorted by `name`, and each id list ascending | `GET /api/secure/falco/macros/summaries`, then `groups?name=` |
| `lists.json` | Per list name: `name`; `items`, the entries' items joined base first; `ids`, `appends`, and `managed` as for macros; and `entries`, each entry's `id` and own `items`, by ascending id. Sorted by `name` | `GET /api/secure/falco/lists/summaries`, then `groups?name=` |

`ids`, `appends`, and `managed` let validation and the deploy of the [Falco definitions](sysdig-falco-1.0.md#snapshot) of `platforms/sysdig.toml` tell a base from its appends, and an entry Sysdig manages from one the organisation wrote, without a request. `entries` (1.13) gives each entry's own text, so a name's text counts the organisation's deployed entries once ([sysdig-falco-1.0](sysdig-falco-1.0.md#resolution)); a snapshot without it is read with `entries` empty. A snapshot written before this revision has none of them: readers treat each as empty, and the next sync writes them, which is a diff to commit once.

Each file is UTF-8 JSON with sorted keys, two-space indentation, and one trailing newline. A sync MUST write `meta.json` only when another file of the snapshot changed or when its `tenant` or `url` no longer matches the tenant's setup, so a re-sync of an unchanged tenant writes nothing and leaves no diff to commit. `url` records the scheme, host, port, and path only: never a user, password, query, or fragment. `sync` paces its calls by the `X-Ratelimit-*` headers: a tenant with 1,302 rule names, 905 macros, and 385 lists needs more calls than one rate-limit window allows.

The snapshot is the source of the offline policy and name checks:

| Check | Without a snapshot | With a snapshot |
|-------|--------------------|-----------------|
| Bare macro or list name, per tenant the rule deploys to | block, then the tenant's `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` (bases with their appends), then the bundled Falco defaults; otherwise `falco_unknown_macro` or `falco_unknown_list`, warning, or `sysdig_falco_not_deployed` when the file defines the name for other tenants | block, then the tenant's `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` (bases with their appends), then the tenant's snapshot (the bundled defaults are not consulted); otherwise the same codes, error, naming each tenant that lacks the name |
| Policy id exists | not checked | `sysdig_policy_missing`, warning (the snapshot may predate the policy); for the tenant's listed policies, once per tenant |
| Policy type fits the source | not checked | `sysdig_policy_type_mismatch`, error |
| Policy is Sysdig-managed | not checked | `sysdig_policy_managed`, error; for the tenant's listed policies, once per tenant |
| Tenant label matches the policy name | not checked | `sysdig_policy_renamed`, warning |
| Policy is enabled | not checked | `sysdig_policy_disabled`, warning, for a policy a block names or a tenant setup supplies whose `enabled` is `false`; editors report it on the id |
| Rule name is free | not checked | `sysdig_rule_name_taken`, warning, when `rules.json` holds the name with an id that is neither in `tunings` nor the one bound in state (a tuning shares its base rule's name and is no clash) |
| `append_to_rule` names a rule | Falco default rules only (`falco_unknown_rule`, warning, otherwise) | the snapshot's rules only (`falco_unknown_rule`, error, otherwise, naming each tenant whose snapshot lacks it) |

Deploy never trusts the snapshot for a write: the [preflight](#preflight) reads the tenant, also for the source of a rule whose [tuning has exclusions](#exclusions).

### Deploy

#### Requests

A new rule is sent as:

```json
{
  "name": "<Falco rule name>",
  "description": "<opentide rule description, whitespace collapsed>",
  "tags": ["<derived tags>"],
  "details": {
    "ruleType": "FALCO",
    "append": false,
    "source": "syscall",
    "condition": {"condition": "<expanded condition>", "components": []},
    "output": "<output>",
    "priority": "warning",
    "minimumEngineVersion": 17,
    "exceptions": [{"name": "…", "fields": ["…"], "comps": ["…"], "values": [["…"]]}]
  }
}
```

`minimumEngineVersion` and `exceptions` are omitted when the block does not set them. A tuning is sent with `"name": "<append_to_rule>"`, `"append": true`, an empty `description` and `tags`, and only `ruleType`, `append`, `condition`, `exceptions`, and `minimumEngineVersion` in `details`; Sysdig appends the condition and exceptions to the tuned rule's, as Falco's `override: {condition: append, exceptions: append}` does.

| Call | Method and path | Body |
|------|-----------------|------|
| Create | `POST /api/secure/rules` | the rule |
| Read | `GET /api/secure/rules/{id}` | — |
| Update | `PUT /api/secure/rules/{id}` | the rule, with `id` and the `version` just read |
| Delete | `DELETE /api/secure/rules/{id}` | — |
| Name check | `GET /api/secure/rules/groups?name=<name>` | — |
| List policies | `GET /api/v2/policies` | — (a bare array) |
| Read policy | `GET /api/v2/policies/{id}` | — |
| Write policy | `PUT /api/v2/policies/{id}` | the policy as just read, with `ruleNames` and `rules` changed |

A policy holds its rules by name only, in `ruleNames` and in `rules` (`[{ruleName, enabled}]`). **Join** appends the rule name to `ruleNames` and `{"ruleName": "<name>", "enabled": true}` to `rules`. **Leave** removes the name from both. Every other property, `version` included, is sent as read.

#### Preflight

Before any write for a rule on a tenant, deploy checks, from the tenant's policy list, each policy the block's own `policies` names (the tenant's listed policies are checked once per tenant, [below](#tenant-policy-checks)):

1. each desired policy exists (`sysdig_policy_missing`);
2. for a policy the block's own `policies` names, its `type` is the policy type of the rule's source (`sysdig_policy_type_mismatch`). The tenant's policies are chosen by type, so none of them mismatches;
3. it is not Sysdig-managed (`sysdig_policy_managed`): its `isDefault` is `true` or its `templateId` is not 0. Sysdig-managed policies cannot take custom rules;
4. it is enabled. A policy whose `enabled` is `false` is reported with the warning `sysdig_policy_disabled`, and the check passes: deploy joins it, and the rule runs once the policy is enabled.

##### Tenant policy checks

Before the first rule write on a tenant, deploy checks every policy of `tenants.setup.policies` once, from the tenant's policy list: it exists (`sysdig_policy_missing`) and is not Sysdig-managed (`sysdig_policy_managed`); it is enabled (`sysdig_policy_disabled`, warning) and carries its `name` label (`sysdig_policy_renamed`, warning). A failed check is reported once for the tenant, naming the policy, never on each rule, and deploy sends nothing to that tenant in the run. `opentide doctor --live` makes the same checks, and validation makes them once per tenant from a committed snapshot (`sysdig_policy_missing` as a warning offline, since the snapshot may predate the policy).

Before a create, a recreate, or the create of a replacement, deploy also checks that the rule name is free: `GET /api/secure/rules/groups?name=<name>` holds no rule that is not a tuning and is not the rule bound in deployment state (`sysdig_rule_name_taken`). A tuning skips this check: it shares its base rule's name, which is no clash. The same call is the [lookup by name](#pull-request-staging) of a rule with no binding, and of the new rule of a replacement: a rule it finds there that deploy adopts or [takes back](../deployment-state.md#inflight-id-record) is no clash.

Before it writes a tuning with a `glob` exclusion, deploy checks by the same call that the tuned rule is not a `windows` one (`exclusion_operator_unsupported`, [Exclusions](#exclusions)).

A failed check (1 to 3, the name check, or the source of a tuned rule) fails the rule on that tenant before any write.

#### Lifecycle

| Block status strategy | Binding in deployment state | Sysdig calls |
|-----------------------|-----------------------------|--------------|
| `INERT` | any | none |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | none | The [lookup by name](#pull-request-staging). None found: preflight, `POST /api/secure/rules`, and the returned `id` and the name are recorded with no policies, and `tuning` for a tuning. One found: the rule is adopted and handled as the next row, its `id` and name recorded in the same shape. Then [reconcile](#reconcile). |
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | present | Finish a pending [replacement](#replacement) first. A run that keeps the bound rule ([row 3c](../deployment-state.md#deploy-decisions)) joins it to no policy when the block's name or kind differs from its own: the rule that takes its place joins them ([opentidehq/opentide#4941](https://github.com/opentidehq/opentide/issues/4941)). `GET /api/secure/rules/{id}`. When the name read differs from the block's, a replacement. Otherwise preflight; when the rule is [unchanged](#unchanged-rules), no `PUT`; else `PUT /api/secure/rules/{id}` with the `version` read and the [write check](#write-safety). Then [reconcile](#reconcile). |
| `DISABLEMENT` | present | A pending [replacement](#replacement) is finished first, as above. The rule is updated as above. Then it leaves every policy in `recorded` ∪ `desired`, and the record keeps no policy ([Disable](#disable)). A tuning is deleted instead, and its binding removed. |
| `DELETION` | present | [Delete](#delete-and-prune). |
| `DISABLEMENT`, `DELETION` | none | The [lookup by name](#pull-request-staging): one found, handled as the rows above and its id recorded; none found, `external_id_missing` (warning) and no write. |

A rule whose `GET` answers `404`, in every run and not only a pull or merge request run, is treated as no binding: it is created again under the create rules after the [lookup by name](#pull-request-staging), which may adopt a copy instead (in a run that persists state the shard id is replaced), with the warning `sysdig_rule_recreated` on a create, and the binding is replaced. For `DISABLEMENT` deploy creates nothing: it removes the binding, with the warning `sysdig_rule_missing`. A `DELETE` that answers `404` succeeds and removes the binding.

A rule is created before its policies are joined, and its binding is written as soon as Sysdig returns the id. When a later step fails, the binding stays, so the next deploy updates that rule instead of creating a second one, and the run reports `sysdig_deploy_partial` with the steps that ran and those that did not.

Per tenant, a run deploys the `[[macros]]` and `[[lists]]` entries of `platforms/sysdig.toml` for that tenant around this lifecycle ([sysdig-falco-1.0](sysdig-falco-1.0.md#ordering)):

1. the entries that are created or updated, before any rule write;
2. the rules, under this lifecycle, their deletes and prunes included;
3. the appends that left the file for the tenant, after every rule delete; then, only on `deploy --retire-definitions`, the bases to retire ([deployment](../deployment.md#retiring-falco-definitions)).

An entry that fails on a tenant holds back, for the run, every rule that names it there; the rule is not sent, and the run reports the entry's failure. Entries carry no status. A full run (with `RELEASE`, not narrowed with `--uuid` or `--file`) brings each tenant to the file; a narrowed run writes only the entries its selected rules name, transitively, and deletes nothing ([sysdig-falco-1.0](sysdig-falco-1.0.md#lifecycle)).

#### Unchanged rules

The rule Sysdig holds is compared with the compiled body, after the [normalisation](#write-safety) the write check uses. An unchanged rule is sent no `PUT`. Reconcile still runs: a policy change alone writes only the policies.

#### Reconcile

After the rule is written, with `desired` its [desired policies](#policy-resolution) and `recorded` the policy ids deployment state holds for it on the tenant. `recorded` is everything deployment state names for the rule's id and name there ([opentidehq/opentide#4780](https://github.com/opentidehq/opentide/issues/4780), [opentidehq/opentide#4781](https://github.com/opentidehq/opentide/issues/4781)), whichever id the deploy ends up with (its binding's, one found by its marker, or one taken back):

- the policies of its shard binding on the tenant;
- those of the entries of its own inflight id record on the tenant: the binding, `displaced`, `duplicates` and [`joined`](../deployment-state.md#inflight-id-record);
- in a run that persists state, those the record holds for a `PREVIEW`-only tenant of the [same backend](../deployment-state.md#tenants-of-one-backend), whose copy production takes over.

A pull or merge request run does not read the shard's binding on another tenant: production's policies are other ones on purpose. Then:

1. **Join** each policy in `desired` whose `ruleNames` lacks the rule.
2. **Leave** each policy in `recorded` and not in `desired`. A policy that answers `404` (deleted in the console) counts as left.
3. Record `desired`.

A join is recorded as soon as its write may have landed: when Sysdig took it, and when the answer does not say (no answer, one cut off, a 5xx), also when the read-back that follows fails ([opentidehq/opentide#4783](https://github.com/opentidehq/opentide/issues/4783)). A join Sysdig refused (a 4xx) is not. A run that cannot write the shard records what it joined the shard's rule to in the record's [`joined`](../deployment-state.md#inflight-id-record).

`desired` is recorded whole, including a policy that already held the rule by hand: deploy adopts that membership, and a later change of `policies` that drops the policy leaves it. A pull or merge request run that updates the shard's own rule does not adopt it: the production run does, once the change has merged. A pull or merge request run that takes the shard's rule back under its former name joins the desired policies and leaves the other recorded ones, as an update of the rule does ([opentidehq/opentide#4855](https://github.com/opentidehq/opentide/issues/4855)). While no shard binds the rule, its record binding then holds the rule taken back with those policies ([row 3c](../deployment-state.md#deploy-decisions)). A policy that holds the rule but is in neither `recorded` nor `desired` was joined by hand (or by sysdig-1.0, see [Deployment state](#deployment-state)). Deploy leaves it alone and reports the warning `sysdig_policy_unrecorded`, naming it. A tuning never joins a policy: the tuned rule's policies apply.

#### Disable

Sysdig has no disabled flag on a rule; a rule in no policy does not run. `DISABLEMENT` leaves every policy in `recorded` ∪ `desired`, the one case besides a delete in which deploy removes the rule from a policy state does not record (a desired policy that held it by hand). A policy in neither set keeps the rule, which then still runs: deploy reports it with `sysdig_policy_unrecorded`, whose message says the rule is still active there. Setting `rules[].enabled: false` in each holding policy was considered and rejected: it would edit memberships a person made, and leave a rule that looks joined everywhere.

#### Replacement

Sysdig keeps a rule's name on update: a `PUT` with a new name answers `200`, raises `version`, and keeps the old name. When the block's Falco rule name (or a tuning's `append_to_rule`) differs from the name read, or the block is a tuning and the binding has no `tuning` (or the reverse), deploy replaces the rule:

1. Preflight for the new name and the desired policies. The new name is [looked up](#pull-request-staging) as for a rule with no binding, in every run: a candidate, one [taken back](../deployment-state.md#inflight-id-record) from `duplicates` or `displaced` included, is the new rule, and step 2 updates it instead of creating one. Only without a candidate must the name be free.
2. `POST /api/secure/rules` with the new name (or `PUT` the rule step 1 found, whose `policies` in the binding below are those [recorded](#reconcile) for it; step 3 then takes it out of those the block does not name). The binding becomes `{id: <new>, name: <new name>, policies: [], replaces: <old id>, replaces_name: <old name>}`, with `tuning` when the block is a tuning and `replaces_tuning` when the old binding had `tuning`.
3. Join the new rule to every desired policy, read each back, and record them.
4. [Retire](#delete-and-prune) the old rule, steps 1 and 2: look up the rules of `replaces_name`, then leave every policy whose `ruleNames` holds it (neither when the binding has `replaces_tuning`). A lookup that no longer lists the `replaces` id finds the old rule already gone: nothing is left, step 5 sends no `DELETE`, and the replacement completes.
5. Retire it, step 3: `DELETE /api/secure/rules/<replaces>`. Then drop `replaces` and `replaces_name` (and `replaces_tuning`) from the binding. One exception: a run that cannot write the shard keeps them in the inflight id record while the shard still binds the deleted rule ([deployment-state](../deployment-state.md#inflight-id-record)), so that a rerun goes by the new rule; a tuning, which has no marker, would else be created again.

**Invariant: a detection is never in zero policies.** Steps 4 and 5 MUST run only after every join of step 3 has landed and been read back. When a join fails, the old rule keeps running in its policies, the binding keeps `replaces`, and the run reports `sysdig_deploy_partial`.

**A run that cannot persist state.** On a tenant that accepts `RELEASE`, a pull or merge request run never deletes, replaces, or unbinds an id the deployment shard holds (row 3c of [deploy decisions](../deployment-state.md#deploy-decisions)). When the old id is the shard's and the run cannot write the shard, steps 4 and 5 never run: the run creates the new rule and joins it to every desired policy (steps 1 to 3), leaves the shard binding as it is, and records the new rule in the inflight id record with `replaces`, `replaces_name`, and (for a tuning) `replaces_tuning` naming the shard's rule, which it leaves where it is, in its policies. A run that cannot persist state reads that record binding over the shard's while its `replaces` equals the shard's id, so a rerun updates the new rule, joins it, and never retires the `replaces` rule; a tuning, which carries no marker, is therefore never created twice. A rule renamed again in such a run (to a name other than the shard rule's) is left on the tenant: the record binds the newest rule, still with `replaces` naming the shard's, and lists the one before it under `duplicates`, for `staging_cleanup` to retire ([deployment-state](../deployment-state.md#inflight-id-record)). When the record binding lists another open change besides this run's (one marked `merged` is not open, [opentidehq/opentide#4782](https://github.com/opentidehq/opentide/issues/4782)), that rule is the other change's staging copy too, and the rename is not made: the run creates, updates and retires nothing, leaves the binding and its list as they are, and reports `sysdig_rule_shared` (warning; the rule's result is `skipped`). The same holds while no shard binds the rule and row 3c keeps the record's, for every block whose name or kind is not that of the rule the record binds, whether or not the binding has `replaces`, and also for one that comes back to the name of the rule it `replaces` ([opentidehq/opentide#4943](https://github.com/opentidehq/opentide/issues/4943)). It is made by the run's next deploy once no other open change lists the rule, or by production after merge. The fold moves the binding into the shard on merge, without displacing, and the production run finishes the replacement (steps 4 and 5). An abandoned change's new rule is retired by `staging_cleanup`, and the shard's rule is left. A detection is therefore never in zero policies. Only a run that persists state retires the replaced id: the production fold, through the record's `displaced` and `staging_cleanup`, or the production replacement itself. A `DELETION` of a binding the shard holds, in such a run, sends nothing and reports `deployment_state_shard_kept` (warning); that includes the retire of a `replaces` rule the shard holds. A `DISABLEMENT` whose shard binding row 3c keeps, and whose block now names the rule differently (renamed while disabled), is not replaced by a create in such a run ([opentidehq/opentide#4341](https://github.com/opentidehq/opentide/issues/4341)): the new rule would join no policy, and the shard's rule would keep running. The [name check](#tenant-policy-checks) still runs, so a name another rule holds still fails the rule. When it passes, the run sends no write and records nothing: it leaves the shard's rule in its policies and reports `deployment_state_shard_kept` (warning), and the production run after merge handles the shard's rule as it does today. When the [lookup by name](#pull-request-staging) finds a rule of the new name carrying the marker, that rule is adopted; when the inflight record binds a rule of this change, that rule is updated. Either is then disabled, as the `DISABLEMENT` row of the table above says. A rule of this change renamed again while disabled (a record binding that carries `replaces`) leaves its policies under its held name, and no further rule is created, unless another open change also lists that binding: then nothing is written, as for any rename again. When a marked rule of the third name is adopted instead ([opentidehq/opentide#4535](https://github.com/opentidehq/opentide/issues/4535)), the change's rule leaves its policies under its held name too (a tuning leaves none), and is listed under `duplicates`; a run that fails between the two leaves the record binding as it was, so a rerun takes both out of every policy. **A rename back** ([opentidehq/opentide#4534](https://github.com/opentidehq/opentide/issues/4534)): when the record binding carries `replaces` equal to the shard's id, and the block has the shard rule's name and kind again and no longer those of the record binding's own rule, the run takes the shard's rule again. (A block that still has the record binding's name and kind updates that rule, whatever `replaces` names: a tuning found gone and created again has the name of the one it replaces.) It updates that rule, or disables it under `DISABLEMENT`, and reconciles it, as it does today. It then retires the change's own rule, the record binding's id, as steps 4 and 5 retire an old rule: out of every policy that holds its name, then deleted ([Retire one rule](#delete-and-prune)); a tuning is only deleted, because the policies that hold its name hold the base rule. Row 3c allows this, since it protects only the shard's ids (the change's own rule is not one, unless the shard's binding still `replaces` it: next paragraph), and a pull or merge request run may replace the record's own bindings. The record then holds no binding for this change on that tenant: the shard binds the id the run deploys, and the next fold would drop a record copy of it. When the retire fails, the run reports `sysdig_deploy_partial` and keeps the record binding as it was, so a rerun reads it (its `replaces` equals the shard's id), takes the back path again, and finishes the retire. When the record binding lists another open change besides this run's (two pull requests share one id, [Concurrency](../deployment-state.md#concurrency)), the rule is that change's staging copy too: the run does not retire it, removes only its own change from the binding's list, and keeps the binding, with its `replaces`, for the other changes, so `staging_cleanup` retires it when the last of them closes; it reports `sysdig_rule_shared` (warning). When the shard's rule is gone from the tenant, there is no rule to take: a rule is created in its place as for a rename again, so with another open change on the list nothing is written. A disabled tuning the shard holds already writes nothing in such a run, because its delete is a `DELETION` of a binding the shard holds. On a `PREVIEW`-only tenant row 3c does not apply: a pull or merge request run acts through the binding it read, normally the inflight record's, and the replacement and the `DELETION` above run as in a run that persists state. A legacy shard binding on such a tenant (one written before the tenant became PREVIEW-only) is the exception to what the run can unbind: a pull or merge request run that deletes through it deletes without unbinding, since it cannot write the shard. The next production `--prune` or `opentide doctor` reports the stale binding, and row 3b resolves it on the next run.

While no shard binds the rule there and production deploys it, or may, a rename may find the rule of the new name by its marker. Either rule may then be production's ([opentidehq/opentide#4883](https://github.com/opentidehq/opentide/issues/4883)). The run updates the rule found and joins it, leaves the old one in its policies, and records the rule found without `replaces`; the rules the binding named before go to `duplicates` ([deployment-state](../deployment-state.md#inflight-id-record)). It reports `deployment_state_shard_kept`. Both rules can run until `staging_cleanup` deletes the one production does not deploy.

**A replacement production has not finished** ([opentidehq/opentide#4603](https://github.com/opentidehq/opentide/issues/4603)). A shard binding can carry a `replaces` of its own: production made the new rule, 43, and a later step failed, so the old one, 42, is still on the tenant and may still be in its policies. Both are the shard's. A run that cannot persist state, on a tenant that accepts `RELEASE`, MUST NOT delete 42, nor take it out of a policy in a step of a replacement, a rename back, or a `DISABLEMENT` under another name, also when the inflight record binds it:

- A pull request that deploys the old name takes 42, which the shard's binding names with its `replaces_name` and kind, and the record binds 42 with `replaces` 43.
- Under the new name again, the run takes 43 back, as in a rename back, and leaves 42 as it is. It reports `deployment_state_shard_kept`, and its change leaves the record's binding, which goes when no other change lists it. The shard still names 42, so it is not listed under `duplicates`.
- Under a third name, the record binds the new rule, with `replaces` 43, and 42 is left. Disabled, no rule is made and nothing is written: 42 stays in its policies, as the shard's rule does.

The same holds for any other rule the record binds or lists while the shard's binding has a `replaces`, such as one an earlier unfinished replacement left: it may be the one that runs. A rename back leaves it in its policies and lists it under `duplicates`, a disable under another name writes nothing for it, `--prune` skips it, and `staging_cleanup` keeps it until production has finished ([the ownership check](../deployment-state.md#the-ownership-check)).

A block that has the name and kind of 42 updates or disables it in place, as it does 43. The next production run finishes the replacement and retires 42.

A binding that carries `replaces` makes the next deploy resume before anything else: it runs the preflight and step 3 again (joining whatever desired policy still lacks the new rule), and only when every join has landed, steps 4 and 5. Where the binding says the new rule is a tuning, step 3 joins no policy, also when the block is now a rule of its own: the tuning's name is the tuned rule's, which would start to run. The block's rule joins the policies when it replaces the tuning, after this. Memberships of the old rule that state did not record are not carried to the new name; they are reported with `sysdig_policy_unrecorded` at step 4.

**A replacement undone** ([opentidehq/opentide#4627](https://github.com/opentidehq/opentide/issues/4627)). Finishing first is wrong when it would retire the only rule that still runs: a rule became a tuning, the deploy stopped before the rule was retired, and the block is a rule again (or a tuning became a rule, and is a tuning again). In a run that finishes the replacement (one that cannot persist state and [keeps the shard's rule](../deployment-state.md#deploy-decisions), row 3c, does not), when all of these hold, the deploy MUST undo the pending replacement instead of finishing it:

- the block and the binding's own rule (the new one) differ in kind, one a tuning and the other not, and the block does not disable the rule;
- the `replaces` rule is still on the tenant and still runs: it is a tuning, or a policy of the tenant holds its name;
- the binding's own rule is in no policy that does not also hold the `replaces` rule. A tuning counts as in none;
- the two are not both tunings.

To undo it, deploy runs the block's preflight (its policies, and its name unless the `replaces` rule has the block's name and kind), then deletes the binding's own rule as steps 4 and 5 do, and only then binds the `replaces` rule again, without `replaces` and with no recorded policy. The block then updates that rule in place, or replaces it as any other. A step that fails before the delete leaves the binding as it was; one after it leaves the `replaces` rule bound, so the next deploy continues from there. The rule's former policies are not known any more: one the block does not name is reported with `sysdig_policy_unrecorded` and left. A `replaces` rule that is answered not found while the tenant still lists it is `sysdig_rule_lookup_failed`, with the binding kept.

**The new rule is gone.** When the binding's own rule is not on the tenant (deleted by hand) and the lookup finds the `replaces` rule under the block's name, by its marker, or for a tuning by the id, name and kind the binding gives, that rule is the block's again: it is updated or disabled, and it MUST NOT then be retired as the `replaces` rule. A tuning cannot be disabled: a `DISABLEMENT` takes none, so the `replaces` tuning is retired and the binding forgotten.

#### Delete and prune

Sysdig refuses to delete a rule that a policy holds (`400`, `still being used by policies`). Two procedures cover it.

**Retire one rule** (an id and its name):

1. look up the rules of that name (`GET /api/secure/rules/groups?name=<name>`). The answer must be a list of rules each with an `id`; a rule's `name` and `details.append` are read where present (a rule without `details.append` counts as not a tuning), and no other member, `tags` included, is needed. When no rule of the list has the id being retired and no read answered that rule in this retire (the pending `replaces` rule, which is retired without a read), that rule is already gone: it counts as retired, nothing is written, no policy is left, and steps 2 and 3 do not run, as [Delete the binding](#delete-and-prune) step 2 reads the lookup for the bound rule. When a read just answered `2xx` for the id (Delete the binding step 2, or the retire-staging read of [the inflight id record](#pull-request-staging)) and the lookup lacks it, read and lookup disagree, as with a renamed rule or a lookup that is inexact or paged (both [not verified](#pull-request-staging)): the retire fails with `sysdig_rule_lookup_failed` (`staging_retire_failed` in retire-staging), nothing is written, and the binding or entry is kept, as Delete the binding step 2 fails a `404` read that the lookup still lists. Otherwise, when the answer holds a rule with another id that is not a tuning (`details.append` not `true`), custom or Sysdig's own, the retire fails with `sysdig_rule_name_taken`, naming those ids, and nothing is written: policies hold rules by name, and that Sysdig refuses a second rule of one name is [not verified](#pull-request-staging), so leaving the policies would take that rule's detection out of them. A lookup that fails, or that is not a list of rules each with an `id`, fails with `sysdig_rule_lookup_failed`, nothing written;
2. leave every policy of the tenant's policy list whose `ruleNames` holds that name, whether or not state records it, Sysdig-managed policies included; a policy that answers `404` counts as left;
3. send `DELETE /api/secure/rules/{id}`; a `404` counts as deleted.

A tuning skips steps 1 and 2: the policies that hold its name hold the tuned rule. Whether the rule is a tuning is read from the binding (`tuning`, or `replaces_tuning` for the rule `replaces` names), never from the tenant.

**Delete the binding**, for `DELETION` and for `--prune` of an orphan shard:

1. when the binding has `replaces`, retire that rule under `replaces_name`, as a tuning when the binding has `replaces_tuning` (the binding always carries `replaces_name` with `replaces`: deployment state refuses one without it);
2. read the rule (`GET /api/secure/rules/{id}`). A 2xx: retire the rule `id` under the binding's `name`, as a tuning when the binding has `tuning`. A `404`, which a route answers too, is the rule gone only when the rule-name lookup (`GET /api/secure/rules/groups?name=<binding name>`) answers a 2xx list in which no rule has the id: then no policy is left and no `DELETE` is sent, since Sysdig refuses to delete a rule a policy holds and a policy that holds the name holds another rule of that name. A lookup that still lists the id fails the rule with nothing written (`read rule <id> answered 404, but the rule-name lookup still lists it`) and keeps the binding: the read's path answered `404` for a rule the tenant lists, and a `DELETE` on that path could take its own `404` for done. Any other answer to the read, a lookup that fails, or one that is not a list of rules each with an `id`, fails the rule with nothing written and keeps the binding;
3. remove the binding. A rule step 2 found gone with nothing written (step 1 retired nothing) is `skipped`, already gone ([deployment](../deployment.md)); one whose step 1 wrote is a delete.

A binding without a `name` (not one opentide writes) skips the read and the lookup, and retires the rule as before.

A replacement's steps 4 and 5 retire the old rule only. A `400 still being used by policies` on a `DELETE` (a policy joined the rule after the list was read) fails with `sysdig_rule_in_use`, and the binding stays as it was before that retire. Retiring `replaces` first means a pruned orphan from an unfinished replacement leaves no rule running.

#### Write safety

| Rule | Why |
|------|-----|
| Each policy `PUT` is preceded by `GET /api/v2/policies/{id}` and sent with the `version` read. Afterwards deploy reads the policy again and checks that the join or leave is there. When it is not, or the `PUT` answers `409`, it reads, writes, and checks once more, then fails with `sysdig_policy_write_conflict`. A policy whose `PUT` is not needed (the join or leave is already there) is not written. | On the tenant, Sysdig applies a policy `PUT` with a stale `version`, overwriting what changed since (a lost update), and refuses one without `version` (`400`). Sysdig's API reference, as published by IBM Cloud Workload Protection, documents `409` for a stale `version`; deploy handles both. |
| A rule `PUT` carries `id` and the `version` just read. Its answer must carry a higher `version` and, after normalisation, the rule sent. Otherwise, and on a `409`, the rule fails with `sysdig_rule_write_dropped`. | On the tenant, Sysdig answers `200` to a rule `PUT` with a stale `version` and drops the change; the reference documents `409`. A `PUT` without `version` is `400`. |
| A `429` is retried on every method, `POST` included (Sysdig did not take the request), after `Retry-After`, else `X-RateLimit-Reset`, else 5 seconds, up to 3 retries; then `sysdig_rate_limited`. | Sysdig limits a token to 1,000 requests per window (`X-Ratelimit-*` headers); its `429` says to retry in 5 seconds. |
| `GET /api/v2/policies` is sent at most once per tenant run, and every later decision uses that list plus the run's own writes. | The list is a bare array of every policy with every rule name (46 policies, about 383 KB on the tenant the RFC records). |

The comparison, for the write check and for [unchanged rules](#unchanged-rules):

| Compared | Normalisation |
|----------|---------------|
| `name`, `description` | as text, trailing white space ignored |
| `tags` | as a set |
| `details.append`, `details.ruleType` | as sent |
| `details.source` | absent equals `syscall`. Create and update send `source`, `syscall` included; Sysdig stores a `syscall` rule without it |
| `details.condition.condition`, `details.output` | as text, trailing white space ignored |
| `details.priority` | case-insensitive; `info` equals `informational` |
| `details.exceptions` | absent equals `[]`; each exception by `name`, `fields`, `comps`, and `values`, an absent `comps` or `values` equal to its default |
| `details.minimumEngineVersion` | absent equals unset |

Not compared: what the answer adds (`id`, `version`, `origin`, `versionId`, `filename`, `createdOn`, `modifiedOn`, `details.description`, `details.condition.components`, `publishedBys`). `details.exceptions` and `details.minimumEngineVersion` are always compared, absent meaning `[]` and unset on either side: a block that drops its last exception or its minimum engine version changes the rule, and MUST be sent a `PUT`. Otherwise, a key that the body's kind never sends is not compared: a tuning's `details.output`, `details.priority`, and `details.source`.

Batching agent updates: deploy MAY send each rule and policy write with `?skipPolicyV2Msg=true` and then one `POST /api/v2/policies/actions?action=forwardPolicyV2Msg` per tenant run, as Sysdig's Terraform provider does. It is a MAY until it is confirmed on a tenant. When used, the forward MUST be sent whenever at least one write of the run landed, a failed run included; a forward that fails is the warning `sysdig_forward_failed`, and the changes reach agents only at their next policy sync, which is not confirmed live either.

#### Failure handling

- **Unconfirmed create.** A create that got no answer, or a `5xx`, MUST NOT be resent: `sysdig_create_unconfirmed`, naming the rule. Sysdig may have created it. The lookup that preceded the create is cached for the run and cannot see it, so the rule fails in this run; the next run's lookup finds it by name and adopts it ([Pull-request staging](#pull-request-staging)), and the failure says so. The operator no longer deletes the rule or records its id by hand.
- **Invalid.** A `400` on create or update from Sysdig's server-side validation (agent and falcocloud versions, [Agent versions](#agent-versions)) fails the rule with `sysdig_rule_invalid` and Sysdig's message ([error bodies](#error-bodies)).
- **Unauthorized.** A `401` or a `403` stops the tenant with `sysdig_tenant_unauthorized`: a refused token, or a role without rule or policy write.
- **Unreachable.** DNS, TLS, and timeouts stop the tenant with `sysdig_tenant_unreachable`.
- **Other answers.** A `GET` or a `DELETE` that got a `502`, `503`, or `504`, or could not connect, is resent on the shared retry policy. A `POST` and a `PUT` are sent once. Any other answer fails the rule with `sysdig_request_failed`, with the status and Sysdig's message.

#### Error bodies

Sysdig answers a refusal with a JSON body whose `message` (else `errors[].message`, else the body as text) is reported. Deploy matches these messages, and only these, case-insensitively, as substrings:

| Message | Meaning | Code |
|---------|---------|------|
| `still being used by policies` | `DELETE` of a held rule | `sysdig_rule_in_use` |
| `refers to a rule that does not exist` | a policy `PUT` joining a rule of another source, or a rule deleted meanwhile | `sysdig_policy_type_mismatch`, whose message names both causes |
| `can not be created in or modified by individual updates` | a custom `observation` rule | `sysdig_source_managed_only` |

Any other `400` on a rule write is `sysdig_rule_invalid` with the message as given. Matching on text is fragile: a message Sysdig rewords falls through to `sysdig_rule_invalid` or `sysdig_request_failed`, never to success.

#### Agent versions

| Engine | Version on 10 December 2026 (EU3) | Use |
|--------|-----------------------------------|-----|
| Linux agent | 14.8.2 | server-side validation of `syscall` rules on create |
| Windows agent | 1.3.0 | server-side validation of `windows` rules |
| falcocloud | 0.1.5 | server-side validation of agentless sources |

The engine's catalogue targets these versions. Syntax that needs a newer libsinsp than the Linux agent ships is the warning `falco_newer_syntax`. `minimum_engine_version` is sent as Sysdig's `details.minimumEngineVersion`, which Sysdig compares with each agent's Falco engine version; opentide does not check it against the versions above.

#### Deployment state

The binding under `platforms.sysdig.<tenant>` ([deployment-state](../deployment-state.md#sysdig-bindings)) is an object:

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `id` | string | yes | The Sysdig rule id, a canonical decimal integer. |
| `name` | string | yes | The rule's name as deployed (a tuning's `append_to_rule`), so a dry run can see a rename and a delete needs no `GET`. |
| `policies` | list[integer] | yes | The policies deploy recorded as desired and that still hold the rule, ascending, distinct ([Reconcile](#reconcile)). Empty for a tuning and for a disabled rule. |
| `replaces` | string | no | The id of the rule a [replacement](#replacement) is retiring, until it is deleted, or, in an inflight id record, while the shard still binds it. |
| `replaces_name` | string | with `replaces` | That rule's name, recorded at the replacement's create, so the retire leaves the right policies. |
| `tuning` | `true` | no | The rule is a [tuning](#tuning-an-existing-rule), so a delete or a prune of an orphan shard leaves no policy without reading the rule (`details.append`). `policies` is then empty. |
| `replaces_tuning` | `true` | no, with `replaces` | The rule `replaces` names is a tuning, recorded at the replacement's create, so the retire leaves no policy. |

```json
{"id": "20482", "name": "Terminal shell in container (opentide)", "policies": [103]}
{"id": "20511", "name": "Terminal shell in container", "policies": [], "tuning": true}
```

`tuning` and `replaces_tuning` are written only as `true`, and only when they hold; absent means false, and `false` fails `deployment_state_shape`. Leaving the policies that hold a tuning's name would take the tuned rule, which may be Sysdig's own, out of them: the binding, written when deploy still had the block, is what tells a prune of an orphan shard that the rule is a tuning.

The binding is only the object form. A bare id string, the form sysdig-1.0 described, fails `deployment_state_shape`: Sysdig deploy had no users before this revision, so no such binding exists to read. Writers MUST write the object form.

#### Pull-request staging

A rule with no binding for the tenant is looked up on the tenant **by its marker tag**, listed by its name, before anything is written, in every run: local, production, and pull or merge request ([deployment-state.md](../deployment-state.md#deploy-decisions)). The lookup is made only when there is no binding in the deployment shard, or, in a run that cannot persist state, in the inflight id record; or when the block's name or kind is not the bound rule's, for the new rule of the [replacement](#replacement). A pull or merge request run therefore never creates a second copy of a rule it created earlier.

**The marker** is the tag `opentide_uuid:<uuid>`, the last of the rule's [tags](#tags), written on every create and update. The create and update bodies, and their goldens, gain that tag. The name is only how the rule is listed: Sysdig lists rules by name, one name per request, and custom rule names are unique per tenant ([Preflight](#tenant-policy-checks) refuses a taken one). The name alone never adopts a rule: a hand-made rule of the same name carries no marker. A tag, not a description line, because the tag list is already a set the [unchanged check](#unchanged-rules) compares, and `description` is the rule's prose. A rule deployed before this revision has no marker until its next update: with a binding it is updated by id and gains the tag; without one it reads as taken by name (`sysdig_rule_name_taken`), and the operator records its id or deletes it.

**The listing.**

| Item | Value |
|------|-------|
| Method and path | `GET /api/secure/rules/groups?name=<name>`, the name URL-encoded |
| Filter | server side, by name, matched as written. Deploy re-checks each rule of the answer client side: its `name` equals the block's name exactly (case and white space included), and its `tags` hold `opentide_uuid:<uuid>` as a whole element, compared after trimming, exact case, with no case folding (the lowercase uuid deploy writes). The name filter is the only way Sysdig lists a rule's `origin` and `details.append`; the client-side checks are what decide |
| Paging | none. Sysdig answers the list whole |
| Page size, cap | none. An answer that is not a list of objects, each with an `id` and a `tags` list, is `sysdig_rule_lookup_failed`. Should Sysdig page this answer (not seen), a page member in it is `sysdig_rule_lookup_failed`, never a partial answer read as whole |
| Requests per tenant | one per rule with no binding, not one per tenant: Sysdig's listing by name takes one name per request. For a create it is the call the [name check](#tenant-policy-checks) already sends, so adoption adds no request to it; for a `DISABLEMENT` or `DELETION` with no binding it is one request where deploy sent none. It is cached for the run by tenant and name, so two rules that share a name (a tuning and its base's siblings) read it once |
| Not used | `GET /api/secure/rules/summaries`, the whole-tenant listing a [snapshot](#tenant-snapshot) reads (one request, 1,302 rule names on EU3). It lists names and ids only: no `origin` and no `details.append`, so deploy would still need the call above to tell a custom rule from Sysdig's and a tuning from its base |

**What is adopted.** From the answer, a rule is a candidate when all hold: its `name` is the block's; its `tags` hold the marker; its `origin` is not `Sysdig`; its `details.append` is `false`; and its `id` is not already bound to another rule uuid, in any shard or inflight record on that tenant, and is not listed in any record's `displaced` or `duplicates` (a candidate so bound or listed is excluded, except one under `duplicates` of this rule's own record, which any run [takes back](../deployment-state.md#inflight-id-record), and one under its `displaced`, which a run that writes the shard or the record takes back, also without the marker). A rule of the name that is not a candidate (no marker, another rule's marker, or Sysdig's own) is never adopted: for a create it is `sysdig_rule_name_taken`, as before.

**A tuning carries no marker and is never adopted,** but for one its own rule's state names, which is [taken](../deployment-state.md#inflight-id-record) by its id, its name and its kind: one the record lists under `duplicates`, one it lists under `displaced` (in a run that writes the shard or the record), one it binds or whose binding `replaces` it (in a run that persists state), or one the binding the run reads `replaces` when the rule that replaced it is gone. It shares its tuned rule's name, Falco does not append tags, and opentide sends it with `tags: []` and an empty `description`; whether Sysdig would keep a tag on an append object is not verified, and a tag Sysdig drops would make every rerun miss. So a tuning with no binding, in the shard or the inflight id record, is created when no custom tuning of its name exists that no binding names. When one or more such tunings exist, the rule fails `sysdig_rule_name_taken`, naming their ids, and nothing is written: by name alone deploy cannot tell its own earlier tuning from a hand-made one. A shard binding counts as naming its tuning in every run: that tuning is not among the tunings no binding names, so no second tuning is created. A tuning bound only by an inflight id record counts as this rule's own only in a run that reads that record, the staging run of a change the record lists: there its name is not a holder. A run that persists state takes a tuning that its own rule's record binds, as it adopts by its marker a rule that is not a tuning ([opentidehq/opentide#4630](https://github.com/opentidehq/opentide/issues/4630)): it updates that tuning and writes the binding into the shard, also when it replaces the rule the shard bound. The same holds for a tuning that record's binding `replaces`, by `replaces_name` ([opentidehq/opentide#4836](https://github.com/opentidehq/opentide/issues/4836)): production's job may have stopped before it wrote the shard, and an open change renamed the tuning since. A `DELETION` or a `DISABLEMENT` takes none. A run that neither persists state nor reads the records for bindings takes none: the rule fails `sysdig_rule_name_taken`, naming the tuning. A tuning only another rule's record binds is that rule's, and its name is not a holder in any run. With two tenants shown to reach one backend, one for pull requests and one for production, each run takes the binding the rule has as a tuning on the other ([tenants of one backend](../deployment-state.md#tenants-of-one-backend), [opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)). A pull or merge request run that publishes the inflight id record never reaches this: its rerun finds the binding in the record.

**Outcomes**, per rule and tenant:

| Lookup | Result | Code | Level |
|--------|--------|------|-------|
| no candidate | create as above, record the id | none | none |
| exactly one candidate (a tuning only when it is [taken back](../deployment-state.md#inflight-id-record)) | adopt: the binding is `{id, name, policies: [], tuning}` (`tuning` only for a tuning), recorded as a create's. Then `GET /api/secure/rules/{id}`, preflight, the [unchanged check](#unchanged-rules) and a `PUT` when it differs, and [reconcile](#reconcile): every desired policy that lacks the rule gets a join, a policy deployment state records for this rule and the block does not name is left, and one that holds the name and is neither recorded nor desired is kept and reported `sysdig_policy_unrecorded`. A `DISABLEMENT` or `DELETION` runs as for a bound rule | `sysdig_rule_adopted` | log record at WARNING |
| several candidates (Sysdig enforces unique names, so this means a tenant where it did not, or two rules carrying one marker) | the rule fails, every id is named, nothing is written | `sysdig_rule_duplicated` | error |
| a rule or tuning of the name that is not a candidate, and none that is | the rule fails, the ids are named, nothing is written. The message says to record the right id in deployment state, or to delete or rename the rule in Sysdig | `sysdig_rule_name_taken` | error |
| the lookup fails | the rule fails, nothing is written, never a create | `sysdig_rule_lookup_failed` | error |
| no candidate, `DISABLEMENT` or `DELETION` | no write | `external_id_missing` | warning |

Dry run never calls Sysdig. The plan shows `create or adopt` for a rule with no binding (`--json` action `adopt`), resolved to `created` or `adopted` in the outcome.

**An unconfirmed create.** `sysdig_create_unconfirmed` is kept: the rule is not resent in the run, and the cached lookup, read before the create, cannot settle it. The next run lists the rule by name, finds the marker the create sent, and adopts it. A tuning's unconfirmed create is not adopted: the next run reads it as `sysdig_rule_name_taken`.

**A rename.** Sysdig keeps a rule's name on update, so a changed Falco rule name is a [replacement](#replacement). On a PREVIEW-only tenant, the pull request run's replacement retires the old rule, bound by the inflight record, after the new one is joined, as [Replacement](#replacement) says. On a tenant that accepts `RELEASE`, a pull request run leaves the shard's old rule (row 3c): it creates the new rule under the new name and joins it, records it in the inflight id record with `replaces` and `replaces_name` naming the shard's rule, and does not retire the old one ([Replacement](#replacement)); after the merge the fold moves that binding into the shard and the production run retires the old rule. A rename that is never merged leaves a new rule that `staging_cleanup` retires like any unmerged binding. With the record lost (a fork, a job without write access, or a run before it was published), the old name is no longer the block's, and the lookup by the new name finds nothing: deploy creates the rule under the new name, and the copy under the old name is orphaned. `opentide deploy retire-staging` cannot see it, as it holds no record of it. This is the position: opentide does not search a tenant for a rule it no longer names, and the operator deletes the orphan in Sysdig. The same holds for a rule renamed in the same pull request after its record was lost.

**The inflight id record.** A pull or merge request run records the binding it created or adopted, in the [shape of the shard](#deployment-state) (`id`, `name`, `policies`, and `tuning`, `replaces`, `replaces_name`, `replaces_tuning` when they hold), in `.opentide/inflight/deployment/<uuid>.json` under `platforms.sysdig.<tenant>`, with the change that holds it in `changes`. `opentide deploy retire-staging` removes the closed change (closed unmerged, or merged into a non-default base) from every list that names it, and never writes a shard. A binding whose `changes` list becomes empty (no open or merged change holds it) is retired, as [Delete the binding](#delete-and-prune) does, after the ownership check and the release guard below: no shard (by its binding's id or its `replaces`), and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the rule read with `GET /api/secure/rules/{id}` carries this rule's marker tag (a tuning carries none, so a tuning is checked by its binding alone). A read answered `404`, which a route answers too, counts as deleted only when the rule-name lookup (`GET /api/secure/rules/groups?name=<binding name>`) answers a `2xx` list of rules, each with an `id`, in which no rule has the id, as [Delete the binding](#delete-and-prune) step 2 does: then the binding is removed and nothing is written. A lookup that still lists the id, fails, or is not such a list is `staging_retire_failed` with the entry kept and nothing written. A `2xx` read whose answer is not that rule (an `id` other than the binding's, a `name` missing or empty, `details` not an object, or `tags` not an array) is `staging_retire_failed` with the entry kept and nothing written. When the binding has `replaces` and no shard binds that id, that rule is retired first, with the same check; a `replaces` id the shard binds (a rename row 3c kept) is skipped, since production owns it, and the new rule is still retired. For a rule, the rules of the binding's name are looked up first, as [Retire one rule](#delete-and-prune) step 1 does (a lookup that lacks the id the read just answered is `staging_retire_failed`, never already gone): another rule of that name with a different id that is not a tuning, custom or Sysdig's own, makes the retire `staging_retire_failed` (`sysdig_rule_name_taken`), with the entry kept and nothing written, since leaving the policies that hold the name would detach that rule's detection; a lookup that fails is `staging_retire_failed` too. Otherwise leave every policy whose `ruleNames` holds the binding's name (`PUT /api/v2/policies/{id}` per policy, read just before and back after, a `404` counting as left), so the rule leaves the policies it was added to, recorded or not; then `DELETE /api/secure/rules/{id}`, a `404` counting as deleted; then the binding is removed. A tuning leaves no policy and is only deleted. Sysdig refuses to delete a rule a policy holds (`sysdig_rule_in_use`), so a failure of either step keeps the binding (`staging_retire_failed`). The release guard: on a tenant that accepts `RELEASE`, retire never deletes a rule that the fetched default-branch tip holds and that targets this tenant (read from the tip, never the pull request's merge ref), because production owns it. A binding whose `replaces` equals the shard's id is the exception: production deploys that rule under the shard's id, so the record's new rule is not what it deploys and is retired, leaving the shard's ([deployment-state](../deployment-state.md#the-release-tenant-guard)). So is any other binding on a tenant whose shard binds another id, and the rule it `replaces`, unless the tip deploys the rule there under that rule's name and kind: then it moves to `duplicates` instead of being forgotten. A rule the guard leaves moves there also when the shard binds nothing. A binding that fails the ownership check is removed from this record, the rule is left on the tenant with its policies, and `staging_retired` is logged as left; this is not `staging_retire_failed`, which is only for a delete the vendor refused (`sysdig_rule_in_use` included), another rule holding the name, or an answer that cannot be read. Unmerged content left on a tenant that accepts both strategies is overwritten at that rule's next production deploy, as on any such tenant today. A binding that still lists a merged change is kept. The scheduled run is a sweep over every record: it also retires a PREVIEW-only tenant's binding that no open or merged change holds or whose rule the tip no longer targets at that tenant, and it covers a stacked pull request merged into another base, which the GitHub `closed` trigger does not fire for. `staging_cleanup` deletes the record's `displaced` and `duplicates` entries on the tenant, each retired the same way and with the same ownership check. For a `displaced` entry the shard proved ownership, so the marker requirement is skipped; the read must still show a custom rule (`origin` not `Sysdig`) of the binding's kind (`details.append` matching `tuning`) and of the binding's `name`. A rule created before the marker existed carries none, so the fold's `displaced` is how it is retired: such a displaced rule is deleted, where a `duplicates` entry or a binding without the marker is left. The release guard applies to the rule a `changes` list holds, not to `displaced` or `duplicates` entries, which production no longer deploys, but for an entry it is about to [take back](../deployment-state.md#inflight-id-record): that one stays listed.

**Not verified.** Against the vendor documentation and a tenant: that Sysdig keeps a tag of the form `opentide_uuid:<uuid>` on a custom rule as sent and returns it in `groups?name=` (Falco tags are free strings, and the recorded `GET` holds tags such as `T1059.004` and `mitre_execution`, but no tag with a colon was sent to a tenant); that `groups?name=` matches the name exactly and not as a prefix or substring (the connector reads it "as written" and re-checks each rule), that it is never paged, how many rules one name can hold, the values `origin` takes for a rule made through the API or the console (only `Sysdig` is told apart), and that Sysdig refuses a second custom rule of one name on every tenant (the name check relies on it). No tenant was queried for this revision.

#### Plan, dry run, and `--json`

A dry run sends nothing: it shows the rule body, and the joins and leaves computed from deployment state and the desired policies. A binding whose `name` differs from the block's shows `replace` with the old and the new name. It cannot know which desired policies already hold the rule, so its joins are those not recorded. With a snapshot, it also shows the offline policy checks. `deploy --json` adds, per rule and tenant, `policies.join`, `policies.leave`, `policies.unrecorded`, `policies.unresolved`, and for a replacement `replaces`. `policies.unresolved` holds the policies of `tenants.setup.policies` that a dry run cannot resolve: without a committed snapshot of the tenant their types are unknown offline, so which of them the rule's source joins is decided at deploy, by type, from the tenant's policy list ([Policy resolution](#policy-resolution)). They are never counted as joins, and a recorded policy among them is not shown as a leave. With a snapshot, and in a real run, `policies.unresolved` is empty. A dry run's `policies.unrecorded` is always empty, since only the tenant knows it. An entry of the `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` is a row of its own, in its place in the tenant's order, with the fields [sysdig-falco-1.0](sysdig-falco-1.0.md#plan-dry-run-and---json) gives it.

### Drift

[Drift](../drift.md) registers four kinds for `sysdig`: `rule` and the three below. Each is in sync when the tenant holds what the repository defines for it.

| Kind | Key | In sync when | Read | Reverse mapping (toward the repository) |
|------|-----|--------------|------|------------------------------------------|
| sysdig_policy_membership | the rule's uuid and a policy id, on a tenant | each desired policy holds the rule, and no policy in `recorded` that is no longer desired still holds it, as [Reconcile](#reconcile) leaves it. For a disablement, no policy of `recorded` ∪ `desired` (desired computed as for an active status) holds it | `GET /api/v2/policies/{id}`, its `ruleNames` | the policy ids the rule is in, to the block's `policies`, only when the block sets them. Not expressible when the block sets none (the tenant chose the policies by type) |
| sysdig_policy_name | a policy id of `tenants.setup.policies` | the policy's name on the tenant equals the `name` label (`sysdig_policy_renamed`) | `GET /api/v2/policies/{id}` | the policy's name, to the `name` label of its `[[tenants.setup.policies]]` table. Direction `repository` only: opentide never renames a policy |
| `rule` | the rule's uuid | the [unchanged check](#unchanged-rules), explained by the profile | `GET /api/secure/rules/{id}` | not expressible: a rule's condition is compiled from the block's parts and expanded macros. A tuning's fields as `rule`'s 1:1 fields where the block holds them |

In drift, `recorded` is what the binding it compares holds, not the other entries [Reconcile](#reconcile) counts: a policy an open pull request joined is a note until production has decided. A membership recorded by hand, in neither `recorded` nor `desired`, is not drift: deploy warns `sysdig_policy_unrecorded`, and drift reports it as a note. For the `rule` kind, a rule held by no policy in `recorded` is disabled; the sysdig_policy_membership kind also reads the desired policies. A rule whose body is in sync but which a policy no longer holds is `in_sync` as a `rule` and `drifted` as a sysdig_policy_membership.

### Drift read-back

How [drift](../drift.md) reads each kind back. It only reads. A tenant's policy listing, and each policy read by id, is made at most once per run when it succeeds; a failed read that does not stop the tenant is made again for the next object.

- **`rule`.** `GET /api/secure/rules/{id}`, the id from the rule's binding in deployment state. The answer is the rule object: `name`, `description`, `tags`, and `details` with `ruleType`, `append`, `source`, `condition.condition`, `output`, `priority`, `exceptions` and `minimumEngineVersion`. It is compared by the [unchanged check](#unchanged-rules), which ignores what Sysdig writes (`id`, `version`, `origin`, `details.description`, `condition.components`). A held rule expected disabled, other than a tuning, also reads the `GET /api/v2/policies` listing for the `ruleNames` of the policies its binding records: a recorded policy listed without `ruleNames` is `unreadable`, and a binding that records no policies is `unreadable`, never `in_sync`.
- **sysdig_falco_definition.** `GET /api/secure/falco/macros/{id}` or `/api/secure/falco/lists/{id}`, the id from `.opentide/states/sysdig-falco/<tenant>.json`. The answer is `{id, name, append, origin, version, condition: {condition}}` for a macro, `items: {items}` in place of `condition` for a list. An enabled entry is expected as the file's (a condition with trailing white space ignored; items in order, so a reorder is `drifted`). An append the file no longer holds is expected absent and is `lingering` while held. A base the file no longer holds is retirable and not read ([sysdig-falco-1.0](sysdig-falco-1.0.md#drift)).
- **sysdig_policy_membership.** `GET /api/v2/policies/{id}` for each policy desired or recorded for the rule, read for its `ruleNames`; the tenant's `GET /api/v2/policies` listing resolves the desired policies of a block that names none (by type) and finds the other policies that hold the rule. One finding per policy desired or recorded: each desired policy holds the rule by name, and no recorded policy that is no longer desired holds it. Under `DISABLEMENT`, no policy of `recorded` ∪ `desired` (desired computed as for an active status) holds it. A policy whose answer by id has no `ruleNames` is `unreadable`. A desired policy whose read by id is a `404` naming it is `missing` when the rule is expected active; a gone policy that is only recorded, or under `DISABLEMENT`, counts as left and is `in_sync`. Any other policy that holds the rule is a note, `sysdig_policy_unrecorded`, never drift.
- **sysdig_policy_name.** `GET /api/v2/policies/{id}` for each policy of `tenants.setup.policies` with a `name` label. The policy's `name` is compared with the label, by the check behind `sysdig_policy_renamed`.
- **Not found.** For every kind, a `404` whose body names the object's id (a whole-number match) is `missing`. Any other `404`, `401` or `403` is `not_reached`.
- **Disablement and deletion.** A tuning's disable deletes it, so it is expected absent and `lingering` while held. Another rule expected disabled is in sync when absent. When held, it must pass the unchanged check and be held by no policy recorded in its binding. Under `DELETION`, a rule is in sync only when absent.
- **Unverified.** The `404` bodies; whether the `GET /api/v2/policies` listing and `GET /api/v2/policies/{id}` answer `ruleNames`; the read form of the Falco `GET` (known only from deploy's own reads).

The fixtures of these read-backs are synthetic: no recorded Sysdig answer exists. They are implemented in opentide (`rule` in #3627, the other kinds in #3628) but not qualified, and the platform's `drift` capability stays `no`.

### Diagnostics

Advisories are [warnings](../validation.md#platform-advisories): validation reports them under their code and never rejects the rule.

| Code | When | Why |
|------|------|-----|
| `sysdig_list_self_reference` | A block list names itself among its items. | Falco loads it and keeps the name as a literal value, which the rule almost never means. On Sysdig, the literal then resolves against a tenant list of the same name, if one exists. Deploy sends what Falco would compile: the literal. |

Configuration, snapshot, and deploy codes:

| Code | Level | When |
|------|-------|------|
| `sysdig_tenant_policies` | error | Configuration load: `tenants.setup.policies` is not an array of `{ id, name?, description? }` tables with distinct integer ids of at least 1 (the 1.0 list of names, and the table keyed by policy type before 1.12, included). |
| `sysdig_source_managed_only` | error | `source: observation`; Sysdig refuses custom rules of that source (`400`). |
| `sysdig_policy_required` | error | A new rule whose resolved policies are empty. |
| `sysdig_policy_missing` | error (warning offline) | A desired policy id is not on the tenant (`GET /api/v2/policies/{id}` answers `404`, or the list lacks it): preflight, deploy, `doctor --live`, `validate --live`. For a policy of `tenants.setup.policies`, once per tenant, never per rule. |
| `sysdig_policy_type_mismatch` | error | A policy the block's own `policies` names is not of the policy type of the rule's source: validation when the snapshot knows the type, preflight otherwise. Never for the tenant's policies, which a rule joins by type. |
| `sysdig_policy_managed` | error | A desired policy is Sysdig-managed (`isDefault`, or `templateId` not 0); such a policy cannot take custom rules. For a policy of `tenants.setup.policies`, once per tenant, never per rule. |
| `sysdig_policy_renamed` | warning | The tenant's name for a policy differs from the tenant setup's `name` label (`description` is never compared). |
| `sysdig_policy_disabled` | warning | A desired policy, from the block or the tenant setup, is not enabled on the tenant: preflight, `doctor --live`, and validation from the snapshot. Deploy still joins it; the rule runs once the policy is enabled. |
| `sysdig_policy_unrecorded` | warning | A policy holds the rule, and neither deployment state nor the block's desired policies name it. Deploy leaves it; after a `DISABLEMENT` the message says the rule still runs there. |
| `sysdig_rule_name_taken` | error (warning offline) | A rule that is not a tuning, not the one bound in state, and not one deploy adopts (it lacks the marker tag), Sysdig's own included, already has the name: preflight, `validate --live`. On deploy, also a tuning with no binding whose name holds a custom tuning no binding names. |
| `sysdig_rule_write_dropped` | error | A rule `PUT` answered `200` without a higher `version` or without the body sent, or answered `409`. |
| `sysdig_policy_write_conflict` | error | A policy changed between read and write: its join or leave was not there on read-back, or the `PUT` answered `409`, and one retry did not land. |
| `sysdig_rule_in_use` | error | `DELETE` answered `400 still being used by policies` after every holding policy was left. |
| `sysdig_rate_limited` | error | A `429` persisted after 3 retries, on any method. |
| `sysdig_deploy_partial` | error | Some of a rule's writes landed and some did not (a create without its joins, a replacement stopped before its delete); the message lists both, and the next deploy finishes them. |
| `sysdig_rule_recreated` | warning | The bound rule was gone (`404`) and was created again. |
| `sysdig_rule_missing` | warning | The bound rule was gone (`404`) on a `DISABLEMENT`; the binding is removed. |
| `sysdig_rule_shared` | warning | The change's own rule (the record binding), in a run that cannot persist state, is also listed by another open change, which the message names. Either the block took the shard's rule back: the rule is left, this change is removed from the binding's list, and the binding is kept for the other changes. Or the block was renamed again: nothing is created or written, and the binding and its list stay as they are; the same for a new rule in place of the shard's (a rename, or a rule gone from the tenant) that would push another open change's older binding out of the record ([deployment-state](../deployment-state.md#inflight-id-record)), where only this change leaves the list; and the same, with the list kept, for a block of another name or kind while no shard binds the rule and row 3c keeps the record's. The message says that the rename waits until the other change merges or closes. |
| `sysdig_create_unconfirmed` | error | A create that got no answer, or a `5xx`; it is not resent, and the next run lists the rule by name and adopts it by its marker tag. |
| `sysdig_rule_adopted` | warning (log record) | The lookup (rules listed by name, adopted by the marker tag) found exactly one rule with no binding, and deploy adopted it. Names the tenant, the id, and the rule uuid. It does not raise `DEPLOYMENT_WARNING_RAISED` and does not change the exit code. |
| `sysdig_rule_duplicated` | error | The lookup (listed by name, matched by marker tag) found several adoptable rules; the rule fails, every id is named, nothing is written. |
| `sysdig_rule_lookup_failed` | error | The lookup (the listing by name) did not answer 2xx after the retries, or answered something that is not a list of rules each with an `id`; the rule fails, nothing is written, and no create follows. |
| `sysdig_rule_invalid` | error | A `400` from Sysdig's server-side validation on create or update, with Sysdig's message. |
| `sysdig_tenant_unauthorized` | error | A `401` or a `403`; the tenant stops. |
| `sysdig_tenant_unreachable` | error | DNS, TLS, or a timeout; the tenant stops. |
| `sysdig_request_failed` | error | Any other answer Sysdig gave a rule's or a policy's request. |
| `sysdig_forward_failed` | warning | The batched `forwardPolicyV2Msg` failed; agents pick the changes up at their next policy sync. |

Engine codes on a Sysdig block ([Falco language](#falco-language)). They are opentide's existing Falco codes, with the severity a Sysdig block gives them; `falco_modifier_unsupported` and `falco_bare_list_operand` are new: `falco_operator_type` reports an operator a field's type refuses, not a modifier a source refuses, and libsinsp accepts the bare operand that Sysdig's `k8s_audit` validator refuses:

| Code | Level | When |
|------|-------|------|
| `falco_unknown_macro` | error with a snapshot, warning without | A bare name in a condition position that, for a tenant the rule deploys to, the block does not define as a macro, nor a base of the `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` for the tenant, nor the tenant's snapshot (with one) or the bundled Falco defaults (without one), and that the file defines for no tenant (otherwise `sysdig_falco_not_deployed`). Appends alone do not define a name. |
| `falco_unknown_list` | error with a snapshot, warning without | The same for a list name in a value position. |
| `falco_modifier_unsupported` | error | `anyof`, `allof`, or `oneof` under any source, in a condition or in exception `comps`. Sysdig's validators refuse them with `unexpected token after 'anyof'`, though libsinsp parses them and Sysdig documents them for agentless sources. Observed on EU3, 11 December 2026: on the Linux agent 14.8.2 for `syscall` and `k8s_audit`, and on falcocloud 0.1.5 for `okta` and `awscloudtrail` (opentidehq/opentide#3499). |
| `falco_unknown_field` | error, or a warning per [Field validation](#field-validation) | A field the source's catalogue does not have. It is a warning under `azure_platformlogs`, and in an `awscloudtrail` output. |
| `falco_unknown_event` | warning under Sysdig (per platform) | An `evt.type` value the catalogue does not know; Sysdig's own rules use undocumented ones (`dns`). |
| `sysdig_falco_not_deployed` | error | A bare name that the `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml` define for other tenants only, where, for a tenant the rule deploys to, no entry of the file and neither the tenant's snapshot nor (without one) the bundled Falco defaults define it ([sysdig-falco-1.0](sysdig-falco-1.0.md#resolution)). The message names the tenants. |
| `falco_bare_list_operand` | error | Under `source: k8s_audit`, `in`, `intersects`, or `pmatch` followed by a bare word or list name (`ka.verb in create`, `ka.verb in my_list`). Sysdig's `k8s_audit` validator refuses it at deploy (`400`, "unexpected token"); libsinsp, and Sysdig for the other sources tested, accept it. The fix is the parenthesised list, `in (create)`. Observed on EU3, 11 December 2026. |

### Query validation

| Check | Sysdig |
|-------|--------|
| `opentide validate` (offline, analysis engine) | yes: the Falco condition, block macros, exceptions' fields, and `output` fields ([Falco language](#falco-language)), and with a [snapshot](#tenant-snapshot), the tenant's macros, lists, policies, and rule names |
| `opentide validate --live` | the tenant checks: `sysdig_policy_missing` and `sysdig_rule_name_taken` |
| `opentide validate query --live` | no (`supported: false`) |
| `opentide query` | no |

### Upgrade from 1.0

A block that declares `platform::sysdig::1.0` is read under this revision's rules: 1.0 blocks are not a second deploy path, because 1.0's deploy rules are what this revision corrects. Sysdig deploy had no users before this revision, so there is no migration tool and no compatibility with 1.0's policy names or its bare-id binding. Most 1.0 blocks validate unchanged under 1.1; these 1.0 shapes are refused:

| 1.0 shape | Code |
|-----------|------|
| Block `policies` given as names | `sysdig_policy_id` |
| Tenant `policies = ["Name", …]` | `sysdig_tenant_policies` |
| Tenant `policies` keyed by policy type (sysdig-1.1 before 1.12) | `sysdig_tenant_policies` |
| `source: aws_cloudtrail`, or another source outside the registry | `sysdig_source_unknown` |
| A new rule with no policy, on the block or the tenant | `sysdig_policy_required` |
| `source: observation` | `sysdig_source_managed_only` |
| `anyof`, `allof`, or `oneof`, under any source | `falco_modifier_unsupported` |
| A macro or list neither the block nor Falco defines, once a snapshot is committed | `falco_unknown_macro`, `falco_unknown_list` (error; a warning without a snapshot) |

A block whose `policies` are names fails with `sysdig_policy_id`: the author replaces each name with the policy's id, from the Sysdig console or `GET /api/v2/policies`. A tenant's list of names, or its table keyed by policy type, is rewritten by hand as one [`[[tenants.setup.policies]]` table](#tenant-setup) per policy id.

Deploy changes for every block, whatever it declares: membership is reconciled against deployment state, a rename is a replacement, and a delete first leaves every policy that holds the rule.

Deployment state needs no migration: no Sysdig deployer state existed before this revision. A bare id string fails `deployment_state_shape` ([Deployment state](#deployment-state)).

## Relationships

- [platforms](index.md) — shared fields, capability matrix, external ids
- [deployment-state.md](../deployment-state.md) — the Sysdig rule id and its recorded policies
- [deployment.md](../deployment.md) — status strategies, `--prune`
- [workspace.md](../workspace.md) — `.opentide/catalogs/`
- [rule-1.0.md](../objects/rule-1.0.md), [rule-1.1.md](../objects/rule-1.1.md) — `response.alert_severity`, `detection_model`, `description`
- [validation.md](../validation.md) — static validation and query validation
- [drift.md](../drift.md) — the Sysdig kinds, in sync and reverse mapping
- [sysdig-1.0](sysdig-1.0.md) — the revision this replaces
- [RFC 0028](../../rfcs/0028-sysdig-live-tenant-corrections.md) — the live observations and the design of this revision; [RFC 0014](../../rfcs/0014-sysdig-falco-platform.md) — the 1.0 design

## Defaults & overrides

| Field | Default |
|-------|---------|
| Falco rule name | Shared `name`, else the opentide rule `name` |
| `desc` | opentide rule `description`, whitespace collapsed |
| `source` | `syscall` |
| `output` | [Output](#output) |
| `priority` | [Priority](#priority), else `WARNING` |
| `policies` | the tenant's listed `policies` whose type the source joins |

## Examples

A new rule, converted from the Falco default rule *Terminal shell in container* (`falcosecurity/rules`, Apache-2.0), renamed because Sysdig already has a rule of that name. `spawned_process`, `container`, `shell_procs`, and `container_entrypoint` are default macros the tenant already has; `allowed_debug_images` and `ci_runners` are this rule's own lists, and `ci_shell` its own macro, expanded at deploy:

```yaml
configurations:
  sysdig:
    enabled: true
    schema: platform::sysdig::1.1
    status: STAGING
    name: Terminal shell in container (opentide)
    condition: >
      spawned_process
      and container
      and shell_procs
      and proc.tty != 0
      and container_entrypoint
      and not container.image.repository in (allowed_debug_images)
      and not ci_shell
    macros:
      - name: ci_shell
        condition: proc.pname in (ci_runners)
    lists:
      - name: allowed_debug_images
        items: [busybox, registry.example.com/ops/toolbox]
      - name: ci_runners
        items: [gitlab-runner, buildkite-agent]
    policies:
      - 103  # opentide container detections
```

A tuning of the same default rule, which joins no policy:

```yaml
configurations:
  sysdig:
    enabled: true
    schema: platform::sysdig::1.1
    status: PRODUCTION
    append_to_rule: Terminal shell in container
    condition: and not proc.pname in (ci_runners)
    lists:
      - name: ci_runners
        items: [gitlab-runner, buildkite-agent]
```

Fixtures:

| Fixture | Proves |
|---------|--------|
| [fixtures/valid/rule-sysdig-complete-1.1.yaml](../../fixtures/valid/rule-sysdig-complete-1.1.yaml) | Every key of the block |
| [fixtures/valid/rule-sysdig-minimal-1.1.yaml](../../fixtures/valid/rule-sysdig-minimal-1.1.yaml) | The smallest block; its policies come from the tenant |
| [fixtures/platforms/sysdig/tenant.toml](../../fixtures/platforms/sysdig/tenant.toml) | The tenant setup, with its `policies` as `[[tenants.setup.policies]]` tables |
| [fixtures/platforms/sysdig/invalid/tenant-policies-keyed.toml](../../fixtures/platforms/sysdig/invalid/tenant-policies-keyed.toml) | `sysdig_tenant_policies`: the table keyed by policy type sysdig-1.1 took before 1.12 |
| [fixtures/platforms/sysdig/policy-103.get.json](../../fixtures/platforms/sysdig/policy-103.get.json) | A policy as `GET /api/v2/policies/{id}` answers it (illustrative values) |
| [fixtures/platforms/sysdig/rule-sysdig-complete-1.1.get.json](../../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.get.json) | The complete rule as `GET /api/secure/rules/{id}` answers it: no `source`, upper-case priority, a trailing newline; equal to the update after [normalisation](#write-safety) |
| [rule-sysdig-complete-1.1.create.api.json](../../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.create.api.json), [.update.api.json](../../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.update.api.json), [.join.api.json](../../fixtures/platforms/sysdig/rule-sysdig-complete-1.1.join.api.json) | The create, the update, and the policy join for the complete block |
| [rule-sysdig-minimal-1.1.create.api.json](../../fixtures/platforms/sysdig/rule-sysdig-minimal-1.1.create.api.json) | The create for the minimal block |
| [fixtures/invalid/rule-sysdig-policy-name.yaml](../../fixtures/invalid/rule-sysdig-policy-name.yaml) | `sysdig_policy_id` (a policy given by name) |
| [fixtures/invalid/rule-sysdig-policy-id.yaml](../../fixtures/invalid/rule-sysdig-policy-id.yaml) | `sysdig_policy_id` |
| [fixtures/invalid/rule-sysdig-policies-empty.yaml](../../fixtures/invalid/rule-sysdig-policies-empty.yaml) | `sysdig_policy_required` |
| [fixtures/invalid/rule-sysdig-source-unknown.yaml](../../fixtures/invalid/rule-sysdig-source-unknown.yaml) | `sysdig_source_unknown` (`aws_cloudtrail`) |
| [fixtures/invalid/rule-sysdig-source-observation.yaml](../../fixtures/invalid/rule-sysdig-source-observation.yaml) | `sysdig_source_managed_only` |
| [fixtures/invalid/rule-sysdig-tuning-output.yaml](../../fixtures/invalid/rule-sysdig-tuning-output.yaml) | `sysdig_tuning_keys` |

The 1.0 fixtures ([rule-sysdig-1.0.yaml](../../fixtures/valid/rule-sysdig-1.0.yaml), [rule-sysdig-tuning-1.0.yaml](../../fixtures/valid/rule-sysdig-tuning-1.0.yaml), and their API bodies) stay valid under this revision.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.41 | 2026-12-25 | [Exclusions](#exclusions): a tuning's entries compile with the event source the tenant's [snapshot](#tenant-snapshot) gives the rule, so every operator that source takes compiles on a rule Sysdig manages, deploy checks that source on the tenant before it writes, and a change of it selects the tuning ([opentidehq/opentide#5070](https://github.com/opentidehq/opentide/issues/5070)); before, only a Falco default rule's source was known, and the others took `contains` alone. |
| 1.40 | 2026-12-25 | [Exclusions](#exclusions) ([opentidehq/opentide#4464](https://github.com/opentidehq/opentide/issues/4464)): text compiles, as a `glob` that spells each letter in both cases; before, every text operator was unsupported, as unproven. `is` on an IP address compiles. Numbers a field cannot hold, letters outside a to z and list names are refused, and so is what a `windows` rule cannot take. |
| 1.39 | 2026-12-24 | Errata, with [deployment-state 1.58](../deployment-state.md). [Replacement](#replacement): while no shard binds the rule and production deploys it, a block with another name or kind than the record binding's rule is not deployed when another open change also lists that rule (`sysdig_rule_shared`) ([opentidehq/opentide#4943](https://github.com/opentidehq/opentide/issues/4943)); a rename back that retires the change's own rule leaves no record binding for merged changes when it retired the rule ([opentidehq/opentide#4942](https://github.com/opentidehq/opentide/issues/4942)). Schema id unchanged. |
| 1.38 | 2026-12-24 | Errata, with [deployment-state 1.57](../deployment-state.md). [Reconcile](#reconcile) ([opentidehq/opentide#4855](https://github.com/opentidehq/opentide/issues/4855)): a pull or merge request run that takes the shard's rule back under its former name leaves the recorded policies the block does not name; before, it left none, so the rule went on running in a policy another open change had joined it to. [What is adopted](#pull-request-staging) ([opentidehq/opentide#4836](https://github.com/opentidehq/opentide/issues/4836)): a run that persists state takes the tuning its own rule's record says the binding `replaces`; before, it failed `sysdig_rule_name_taken` until the change that renamed the tuning merged. [Lifecycle](#lifecycle) ([opentidehq/opentide#4941](https://github.com/opentidehq/opentide/issues/4941)): such a run joins a rule it is about to replace to no policy; the binding of the new rule could not say where the old one was put. |
| 1.37 | 2026-12-24 | Erratum, [a run that cannot persist state](#replacement) ([opentidehq/opentide#4883](https://github.com/opentidehq/opentide/issues/4883)), with [deployment-state 1.55](../deployment-state.md): while no shard binds the rule, a rename to a rule found by its marker records no `replaces`, since either rule may be production's. |
| 1.36 | 2026-12-24 | Errata, [Reconcile](#reconcile), with [deployment-state 1.53](../deployment-state.md): every policy deployment state names for the rule counts as recorded, also for a rule found by its marker ([opentidehq/opentide#4780](https://github.com/opentidehq/opentide/issues/4780), [opentidehq/opentide#4781](https://github.com/opentidehq/opentide/issues/4781)); before, a disabled rule went on running in a policy a pull request had joined it to. A join that may have landed is recorded though its read-back failed ([opentidehq/opentide#4783](https://github.com/opentidehq/opentide/issues/4783)). A merged change does not hold back a rename ([opentidehq/opentide#4782](https://github.com/opentidehq/opentide/issues/4782)). |
| 1.35 | 2026-12-24 | Erratum, [What is adopted](#pull-request-staging) ([opentidehq/opentide#4702](https://github.com/opentidehq/opentide/issues/4702)), with [deployment-state 1.50](../deployment-state.md): a run that persists state takes back a rule or a tuning its own record lists under `displaced`, also a rule without the marker. |
| 1.34 | 2026-12-24 | Errata, [replacement](#replacement) ([opentidehq/opentide#4627](https://github.com/opentidehq/opentide/issues/4627)): a pending replacement that would retire the only rule still running, since the block changed kind again, is undone instead of finished; before, the detection was in no policy until the block's own rule joined, and for good when that failed. A `replaces` rule found again as the block's, after the rule that replaced it was deleted by hand, is not retired, and a tuning so named is taken again. [Pull-request staging](#pull-request-staging) ([opentidehq/opentide#4630](https://github.com/opentidehq/opentide/issues/4630)): a run that persists state takes the tuning its own rule's inflight id record binds, instead of failing `sysdig_rule_name_taken` until the pull request closes. As in deployment-state 1.49. |
| 1.33 | 2026-12-23 | Erratum, [Pull-request staging](#pull-request-staging) ([opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)): a tuning is bound across two tenants shown to reach one backend, with deployment-state 1.46. Before, a pull request through the staging tenant failed `sysdig_rule_name_taken` on production's tuning, and production on the staging tenant's after the merge. |
| 1.32 | 2026-12-23 | Erratum, [Replacement](#replacement) ([opentide#4626](https://github.com/opentidehq/opentide/issues/4626)): a pending replacement whose new rule is a tuning joins no policy when the next deploy finishes it, whatever the block has become. |
| 1.31 | 2026-12-23 | Erratum, [Replacement](#replacement) ([opentidehq/opentide#4603](https://github.com/opentidehq/opentide/issues/4603)): in a run that cannot persist state, the rule the shard's own binding still `replaces` is production's to retire, and until it is, no other rule the record holds is retired or taken out of its policies either. A rename back leaves it with `deployment_state_shard_kept`, and a disable under a third name writes nothing for it. Both had treated it as the change's own rule, because the record bound it. As in deployment-state 1.43. |
| 1.30 | 2026-12-23 | Erratum, [a run that cannot persist state](#replacement) ([opentidehq/opentide#4535](https://github.com/opentidehq/opentide/issues/4535)): a rule of the change renamed again while disabled leaves its policies also when a marked rule of the third name is adopted in its place. It was left in them, running, until the change closed. |
| 1.29 | 2026-12-23 | Erratum, [Replacement](#replacement) and [What is adopted](#pull-request-staging) ([opentide#4575](https://github.com/opentidehq/opentide/issues/4575)), with [deployment-state 1.39](../deployment-state.md): a rule renamed again in a run that cannot persist state lists the rule before it under the record's `duplicates`, from which a later run of the same rule, production's included, takes it back, by its marker or, for a tuning, by the list; and a run that cannot write the shard keeps `replaces` after it deleted the old rule, while the shard still binds it. A rename again of a rule another open change also lists is not made, and reports `sysdig_rule_shared`. Written out: a replacement looks its new name up first, in every run; a rename back is only for a block that no longer has the record binding's own name and kind; the release guard moves a binding beside another shard rule to `duplicates`, as deployment-state. Schema id unchanged. |
| 1.28 | 2026-12-23 | Erratum, [a run that cannot persist state](#replacement) ([opentidehq/opentide#4534](https://github.com/opentidehq/opentide/issues/4534)): a block renamed back to the shard rule's name, while the record binding carries `replaces` equal to the shard's id, takes the shard's rule again (updated, or disabled) and then retires the change's own rule as steps 4 and 5 do (a tuning only deleted); the record keeps no binding for this change, and a failed retire is `sysdig_deploy_partial` with the binding kept for a rerun. Before, the change's own rule stayed in its policies with no record or shard naming it. When another open change also holds that binding, the rule is left, only this change leaves the list, and the new warning `sysdig_rule_shared` is reported. Deployment-state 1.38 row 3c says the same. |
| 1.26 | 2026-12-23 | Erratum, [a run that cannot persist state](#replacement) ([opentidehq/opentide#4341](https://github.com/opentidehq/opentide/issues/4341)): a `DISABLEMENT` whose shard binding row 3c keeps and whose block was renamed is not replaced by a create (which made a rule in no policy while the shard's rule kept running): after the name check, the run sends no write, records nothing, leaves the shard's rule in its policies, and warns `deployment_state_shard_kept`; production handles it after merge. A marked rule of the new name is adopted, or the record's own rule updated, and disabled; a rule of this change renamed again while disabled leaves its policies under its held name, with no further create. Deployment-state 1.35 row 3c says the same. |
| 1.25 | 2026-12-23 | Erratum, [Retire one rule](#delete-and-prune) step 1 ([opentidehq/opentide#4420](https://github.com/opentidehq/opentide/issues/4420)): a lookup that lacks the id counts the rule as already gone only where no read answered it (the pending `replaces` rule); where a read just answered `2xx` for the id (Delete the binding step 2, the retire-staging read), read and lookup disagree and the retire fails with `sysdig_rule_lookup_failed` (`staging_retire_failed` in retire-staging), nothing written, binding or entry kept, mirroring step 2's rule for a `404` read the lookup still lists. |
| 1.24 | 2026-12-23 | Erratum, [Retire one rule](#delete-and-prune) step 1 ([opentidehq/opentide#4420](https://github.com/opentidehq/opentide/issues/4420)): a lookup that answers a valid list in which no rule has the id being retired finds that rule already gone, so it counts as retired with nothing written and no policy left, as Delete the binding step 2 reads it; a hand-deleted `replaces` rule whose name another rule now holds no longer fails `sysdig_rule_name_taken` forever. The lookup needs each rule's `id`, and reads `name` and `details.append` where present, never `tags`. [Replacement](#replacement) steps 4 and 5 cite Retire one rule's steps 1 and 2 (lookup, leave) and step 3 (`DELETE`). |
| 1.23 | 2026-12-23 | Erratum, [Retire one rule](#delete-and-prune) and the inflight-record retire ([opentidehq/opentide#4419](https://github.com/opentidehq/opentide/issues/4419)): before leaving the policies that hold the name, the retire looks up the rules of that name; another rule with a different id that is not a tuning, custom or Sysdig's own, fails the retire (`sysdig_rule_name_taken`; `staging_retire_failed` in retire-staging) with the entry kept and nothing written, because policies hold rules by name and Sysdig's name uniqueness is not verified. Retire-staging's rule read must answer that rule, with a non-empty `name`, a `details` object and a `tags` array, else `staging_retire_failed`; a read answered `404` counts as deleted only when the rule-name lookup answers a list without the id, as Delete the binding step 2 does, and a lookup that lists it or fails is `staging_retire_failed`. |
| 1.22 | 2026-12-23 | Clarification of the unmarked tuning: a shard binding names its tuning in every run; a tuning bound only by an inflight id record is this rule's own only in a run that reads that record (the staging run of a change it lists), and a run that does not read records (a persisting production run) treats it as a name holder, `sysdig_rule_name_taken`, with no second tuning and no double append. |
| 1.21 | 2026-12-22 | With [deployment-state 1.25](../deployment-state.md) (opentidehq/opentide#4276): a rename row 3c keeps is recorded in the inflight id record as the new rule with `replaces`, `replaces_name`, and `replaces_tuning` naming the shard's rule; a run that cannot persist state reads it over the shard's while its `replaces` equals the shard's id, so a rerun recreates neither the rule nor a tuning; the fold moves it into the shard without displacing and production finishes the replacement. On abandon the new rule is retired despite the release guard and a `replaces` the shard binds is skipped. |
| 1.20 | 2026-12-21 | Pull-request staging ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)): every rule except a tuning carries the marker tag `opentide_uuid:<uuid>`, last of its tags. A rule with no binding is listed by its name, exactly, before a create, delete, or disable, in every run, through the `GET /api/secure/rules/groups?name=` call the name check already sends (one per rule with no binding, cached per tenant and name for the run), and only the custom rule of that name that carries the marker is adopted, its policies reconciled; a rule of the name without it stays `sysdig_rule_name_taken`. Several are `sysdig_rule_duplicated`, a failed lookup is `sysdig_rule_lookup_failed`, never a create. A tuning carries no marker and is never adopted: an unbound custom tuning of its name is `sysdig_rule_name_taken`. New codes `sysdig_rule_adopted`, `sysdig_rule_duplicated`, `sysdig_rule_lookup_failed`. `sysdig_create_unconfirmed` is kept and settled by the next run. The inflight id record, and `opentide deploy retire-staging` leaving the policies and deleting the rule; a renamed rule whose record is lost is orphaned; in a run that cannot persist state a replacement whose old id is the shard's creates and joins the new rule, records it without `replaces`, and leaves the old rule, and a `DELETION` of a shard-bound rule sends nothing (`deployment_state_shard_kept`, warning), so a rule is never in zero policies; `retire-staging` removes the closed change, never writes a shard, deletes a binding whose list empties (no open or merged change holds it) after the ownership check (no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the rule carries the marker) and, on a `RELEASE` tenant, a release guard (it never deletes a rule the fetched default-branch tip holds that targets the tenant); a binding failing either check is removed and the rule left, logged `staging_retired` as left, and `staging_retire_failed` is only for a refused delete or an unreadable answer; and `staging_cleanup` deletes `displaced` and `duplicates` the same way (for `displaced` the marker requirement is skipped, the shard having proved ownership, so a pre-marker displaced rule is retired); the marker tag is matched exact case on a whole trimmed tag, excluding ids bound to another rule uuid or listed in `displaced` or `duplicates`; the shard-kept rules of this paragraph apply to tenants that accept `RELEASE`, and a PREVIEW-only tenant's pull-request run replaces and deletes through the record's binding, so its rename retires the old record-bound rule after the new one is joined, while on a `RELEASE` tenant production or `displaced` retires it after merge; a `404` binding is re-looked-up in every run; a record binding counts as naming a tuning in production and pull-request runs, so no second tuning is created; a pull-request run deleting through a legacy shard binding on a PREVIEW-only tenant deletes without unbinding, and the next production `--prune` or `opentide doctor` reports it and row 3b resolves it. Replaces "deploy never lists rules". The create and update bodies and goldens gain the tag. Schema id unchanged. |
| 1.19 | 2026-12-17 | [Delete and prune](#delete-and-prune): deleting the binding reads the rule first. A `404` is the rule gone only when the rule-name lookup answers a list without its id; then nothing is written (no policy left, no `DELETE`), the binding is removed, and the rule is `skipped`, already gone. A failed read or lookup, or a lookup that still lists the id after the read's `404`, fails the rule with nothing written ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). Before, every policy holding the name was left first, and the `DELETE`'s `404` counted as deleted, which could take another rule of that name out of its policies. Unverified: the read's and the lookup's answers for a missing rule, from the stand-in tenant and not a recording. Schema id unchanged. |
| 1.18 | 2026-12-13 | [Drift read-back](#drift-read-back): each kind's endpoint, not-found signal and answer, for drift 1.4. The Drift table's membership row under a disablement is `recorded` ∪ `desired`, as drift 1.3 has it, no longer "nothing is desired". In sync is "the tenant holds what the repository defines", no longer "the next deploy would send it nothing" (drift 1.3). The read-backs are implemented (opentide#3627, opentide#3628) but not qualified: the fixtures are synthetic. |
| 1.17 | 2026-12-13 | [Drift](#drift): the kinds sysdig_policy_membership and sysdig_policy_name, and `rule`, with their key, in sync, read, and reverse mapping ([RFC 0024](../../rfcs/0024-drift-detection.md)). |
| 1.16 | 2026-12-12 | The organisation's Falco macros and lists are the top-level `[[macros]]` and `[[lists]]` of `platforms/sysdig.toml`, beside the tenants ([sysdig-falco-1.0](sysdig-falco-1.0.md) draft rev. 3, opentidehq/opentide#3560): a separate `platforms/sysdig-falco.toml` (1.13 to 1.15, opentide 1.3.0) is refused with `sysdig_falco_file_moved` and never read. Keys, codes, resolution and deploy are unchanged. |
| 1.15 | 2026-12-12 | Plan, dry run, and `--json`: a rule row's `policies` gains `unresolved`, the tenant's listed policies a dry run cannot resolve without a committed snapshot. They are resolved by the source's type at deploy, never counted as joins, and a recorded one among them is not shown as a leave. It is empty with a snapshot and in a real run (opentidehq/opentide#3548, #3553). Additive. Schema id unchanged. |
| 1.14 | 2026-12-11 | Deploy of the organisation's Falco definitions, the entries of `platforms/sysdig-falco.toml` ([sysdig-falco-1.0](sysdig-falco-1.0.md), [RFC 0029](../../rfcs/0029-falco-definitions.md), affected-specs rows (a) and (f); opentidehq/opentide#3457): deploy MAY create, update, and delete a Falco macro or list as such an entry, and no other way. Per tenant, entries that are created or updated go before any rule write, and appends that left the file after every rule delete; a failed entry holds back the rules that name it. Only a full run (with `RELEASE`, not narrowed) removes entries; a narrowed run writes only those its selected rules name, transitively. Their ids are kept in `.opentide/states/sysdig-falco/<tenant>.json` ([deployment-state](../deployment-state.md#sysdig-falco-definitions-state) 1.16). Schema id unchanged. |
| 1.13 | 2026-12-11 | Resolution through the organisation's Falco definitions, the `[[macros]]` and `[[lists]]` of `.opentide/configurations/platforms/sysdig-falco.toml` ([sysdig-falco-1.0](sysdig-falco-1.0.md), [RFC 0029](../../rfcs/0029-falco-definitions.md) rewritten, affected-specs rows (b), (c), (e); opentidehq/opentide#3493). For each tenant the rule deploys to (the block's `tenants`, else every Sysdig tenant, with or without a snapshot), a bare name resolves against the block, then the file's enabled entries for the tenant (bases with their one append), then the tenant's snapshot or, without one, the bundled defaults. A name the file defines for other tenants only, which no step defines for a tenant the rule deploys to, is `sysdig_falco_not_deployed`, an error; an append alone defines no name. The snapshot's `macros.json` and `lists.json` gain `entries`, each entry's `id` and own `condition` or `items`, so a name's text counts each entry once; an older snapshot reads it as empty. The `falco::1.0` object family 1.11 referred to is withdrawn. Schema id unchanged. |
| 1.12 | 2026-12-11 | Tenant `policies` is a flat list, one `[[tenants.setup.policies]]` table per policy with `id` (required), and `name` and `description` (labels). A rule whose block sets no `policies` joins the listed policies whose type, read from the tenant (its policy list at deploy, the snapshot offline), is the type its source joins; none is `sysdig_policy_required`, at deploy before any write, and offline when the tenant lists no policy at all or, matching types, from a snapshot. `sysdig_policy_type_mismatch` applies to a block's own `policies` only. The table keyed by policy type fails with `sysdig_tenant_policies`, with no migration: Sysdig deploy has no users yet. `description` is never compared with the tenant. A listed policy the tenant lacks (`sysdig_policy_missing`) or that Sysdig manages (`sysdig_policy_managed`) is reported once per tenant, never per rule ([Tenant policy checks](#tenant-policy-checks)); deploy then sends nothing to that tenant. New invalid fixture `tenant-policies-keyed.toml`. Breaking for configuration; amends [RFC 0028](../../rfcs/0028-sysdig-live-tenant-corrections.md) §8. Schema id unchanged. |
| 1.11 | 2026-12-11 | The snapshot's `macros.json` and `lists.json` record per name `ids` (every entry of the name), `appends` (the ids among them that append), and `managed` (the ids among them whose `origin` is `Sysdig`), each ascending, so the deploy of [`falco::1.0` definitions](../objects/falco-1.0.md) can tell a base from its appends and Sysdig's entries from the organisation's. An older snapshot reads them as empty. This is [RFC 0029](../../rfcs/0029-falco-definitions.md)'s affected-specs row (d), implemented in opentidehq/opentide#3513. Rows (b), (c), and (e), resolution through the workspace's definitions, follow with their implementation. Schema id unchanged. |
| 1.10 | 2026-12-11 | The exception `comps` row says what 1.9 already requires: a modified operator is Falco only, and Sysdig refuses it (`falco_modifier_unsupported`) (opentidehq/opentide#3499). Schema id unchanged. |
| 1.9 | 2026-12-11 | Corrected from EU3, 11 December 2026. `falco_modifier_unsupported` covers every source, not only `syscall` and `windows`: `= anyof (...)` was refused with `unexpected token after 'anyof'` on the Linux agent 14.8.2 (`syscall`, `k8s_audit`) and on falcocloud 0.1.5 (`okta`, `awscloudtrail`) (opentidehq/opentide#3499). `evt.around[N]` takes only `=` (`falco_operator_type`). New [Field validation](#field-validation) section: an unserved field is an error, except under `azure_platformlogs` (no validator, a warning everywhere) and in an `awscloudtrail` output (outputs not validated, a warning); Sysdig refuses an unserved output field with `invalid formatting token` under `k8s_audit` and `okta` (opentidehq/opentide#3498). Delete and prune drops the branch for a binding without `replaces_name`, which deployment state refuses ([deployment-state 1.15](../deployment-state.md)). Schema id unchanged. |
| 1.8 | 2026-12-11 | The binding records `tuning: true` for a tuning, and `replaces_tuning: true` while a replacement retires one, so a delete, a prune of an orphan shard, or a replacement's retire knows offline that the rule's name is the tuned rule's and leaves no policy ([deployment-state 1.15](../deployment-state.md), [specifications#148](https://github.com/opentidehq/specifications/issues/148)). Absent means false. A block that becomes a tuning, or stops being one, is a replacement. Schema id unchanged. |
| 1.7 | 2026-12-11 | With a committed snapshot, a bare name resolves against the block and the snapshot only: the bundled Falco defaults are not consulted, and an unknown name (`falco_unknown_macro`, `falco_unknown_list`, `falco_unknown_rule`) is an error that names each tenant whose snapshot lacks it. Without a snapshot, unchanged. Schema id unchanged. |
| 1.6 | 2026-12-11 | `falco_bare_list_operand`, an engine error: under `source: k8s_audit`, a list operator followed by a bare word or list name, which Sysdig's `k8s_audit` validator refuses at deploy though libsinsp accepts it (opentidehq/opentide#3494; EU3, 11 December 2026: `in`, `intersects`, and `pmatch` refused for `k8s_audit`, accepted for `awscloudtrail`, `gcp_auditlog`, `github`, `okta`, `syscall`, and `azure_entra`). Schema id unchanged. |
| 1.5 | 2026-12-11 | `sysdig_policy_disabled`, a warning: a block's policy or a tenant setup's default is not enabled on the tenant. Deploy's preflight and `opentide doctor --live` report it and still deploy; validation reports it from the snapshot's `enabled`. Schema id unchanged. |
| 1.4 | 2026-12-11 | No migration path and no 1.0 compatibility: Sysdig deploy had no users. `sysdig_policy_name` is removed: a policy given by name fails with `sysdig_policy_id`, and a tenant's 1.0 list of names with `sysdig_tenant_policies`. `opentide migrate` is no longer part of this platform. The binding is only the object form: a bare id string fails `deployment_state_shape` ([deployment-state 1.14](../deployment-state.md)). `rule-sysdig-policy-name.yaml` now expects `sysdig_policy_id`. A `platform::sysdig::1.0` block is still read under this revision. Schema id unchanged. |
| 1.3 | 2026-12-10 | `platform::sysdig::1.1`, replacing [sysdig-1.0](sysdig-1.0.md); a `platform::sysdig::1.0` block is read under it ([Upgrade from 1.0](#upgrade-from-10)). Corrected from a live Sysdig Secure SaaS tenant (EU3, 10 December 2026) ([RFC 0028](../../rfcs/0028-sysdig-live-tenant-corrections.md), [specifications#132](https://github.com/opentidehq/specifications/issues/132)): policies by integer id; the tenant's `policies` keyed by policy type; a new rule needs a policy; Sysdig-managed policies are never joined; the source registry with its field reference (`aws_cloudtrail` refused for `awscloudtrail`, `observation` managed-only); membership reconciled against deployment state, which records the policy ids; a rename is a replacement; delete and prune leave every holding policy first; preflight; write safety; the tenant snapshot (`opentide sync sysdig`); `opentide migrate`. |
| 1.27 | 2026-12-23 | [Exclusions](#exclusions): native: Falco exceptions of the rule, for numbers, booleans and networks; string operators unsupported until verified ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
