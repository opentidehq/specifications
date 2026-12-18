# RFC 0025: Exclusions on every platform

- **RFC:** 0025
- **Title:** Exclusions on every platform
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-04
- **Issue:** [opentidehq/specifications#120](https://github.com/opentidehq/specifications/issues/120)
- **Related:** [RFC 0021](0021-defender-graph-beta-detection-rules.md) (Defender `exclusions`), [RFC 0007](0007-elastic-security-platform.md) (Elastic `exceptions`), [RFC 0014](0014-sysdig-falco-platform.md) (Falco `exceptions`), [RFC 0016](0016-bitdefender-gravityzone-platform.md) (GravityZone exclusion rules refused), [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (log source columns), [RFC 0023](0023-backtesting-and-alert-budgets.md) (exceptions with a mandatory expiry; per-tenant backtests), [RFC 0005](0005-sharing-system.md) (what sharing exports)
- **Implementation:** opentidehq/opentide, to be tracked once accepted: the shared exclusion model in `opentide-schema`, the per-language compilers in `opentide-compile`, the native writers in `opentide-connectors`, `opentide exclusions`, MCP `list_exclusions`
- **Status note (2026-12-18):** not started; no opentide implementation.

This RFC is a **draft**. It changes no spec, fixture or schema. On acceptance, the specs it names in [Affected specs](#1-affected-specs) land with their fixtures, `SPECS.md` and `CHANGELOG.md`.

Research was done on 2026-12-04 against the fourteen platform specs in `specs/platforms/`, opentide's KQL exclusion compiler (`crates/opentide-compile/src/kql.rs`, `crates/opentide-kql/src/lib.rs`) and the vendors' public API references. A vendor fact the public sources did not settle is marked **(unverified)** and listed, with the probe that settles it, in [Unresolved questions](#unresolved-questions).

## Summary

Sentinel and Defender blocks carry `exclusions`: KQL fragments, each optionally scoped to one tenant, that deploy appends to the rule's query. The idea is right: the detection logic stays one shared text, and what one tenant considers normal (its build agent, its scanner, its admin's service account) is kept apart from it, named, and explained. The same need exists on the twelve other platforms, which have nothing comparable, and the KQL design has grown limits that block it from spreading.

This RFC makes exclusions a **first-class, cross-platform feature**:

1. **One shape on every block.** `exclusions` becomes a [shared platform key](../specs/platforms/index.md#shared-platform-block) with one model: an id, a reason, an owner, an expiry, the tenants it applies to, and a **structured `match`** (field, operator, values) that opentide compiles into each platform's language. The raw fragment of today stays as the escape hatch (`raw`), checked to be a filter.
2. **Compiled, not appended.** Each platform declares how an exclusion reaches the vendor: **native** (the vendor's own per-rule exception object: Elastic exception items, Falco exceptions, Datadog suppression rules), **inline** (a negated filter compiled into the query, in the platform's language, escaped by the engine), or **unsupported** (an error, never a silent drop).
3. **An exclusion catalog outside the rules.** Tenant knowledge (hostnames, accounts, subnets) moves out of shared detection content into `objects/exclusions/`, a new object family (`exclusion::1.0`) that selects the rules it applies to by uuid, tag, objective or platform. One entry can tune forty rules; sharing never exports it.
4. **A lifecycle.** Every exclusion has an owner and an expiry (mandatory by workspace policy, on by default for the catalog). `validate` warns before expiry and fails after; deploy stops applying an expired exclusion; `opentide exclusions` lists, audits and reports them, and [RFC 0023](0023-backtesting-and-alert-budgets.md)'s backtest measures what each one removes.
5. **Visible per tenant.** The plan, the dry run and `--json` show, per rule and tenant, which exclusions applied, in which mode, and the compiled query or native object. Tenant names an exclusion uses must be configured tenants.

```yaml
configurations:
  sentinel:
    query: |
      DeviceProcessEvents
      | where ProcessCommandLine has "-EncodedCommand"
    exclusions:
      - id: build-agents-encoded-ps
        reason: The build agents run encoded PowerShell on purpose.
        owner: detection-engineering
        expires: 2027-06-30
        tenants: [fabrikam]
        match:
          - field: DeviceName
            any: [build-agent-01, build-agent-02]
          - field: InitiatingProcessAccountName
            is: svc_build
```

Deployed to `fabrikam`, the query sent is:

```kql
DeviceProcessEvents
| where ProcessCommandLine has "-EncodedCommand"
| where not((DeviceName in~ ("build-agent-01", "build-agent-02") and InitiatingProcessAccountName =~ "svc_build"))
```

## Motivation

### What exists today

| Platform | Mechanism | Scope | Shape |
|----------|-----------|-------|-------|
| `sentinel`, `microsoft_defender` | block `exclusions[]` | per tenant (one name) | raw KQL fragment appended after `query`, plus `let` scalars prepended |
| `elastic` | block `exceptions` | every tenant | ids of exception lists that must already exist on each Kibana space |
| `sysdig` | block `exceptions[]` | every tenant | Falco exceptions (`fields`, `comps`, `values`), vendor-native |
| `bitdefender` | — | — | GravityZone exclusion rules (`type: 2`) refused (`bitdefender_rule_kind`) |
| the other nine | — | — | none: the base query is edited, or the rule is forked per tenant |

### Problems

1. **Twelve platforms have no per-tenant tuning.** An MSSP or a multi-tenant SOC that deploys one Splunk, Elastic or SecOps rule to several customers must either put one customer's noise into everyone's query or fork the rule. Forks drift: a fix to the detection logic lands in one copy.
2. **The KQL fragment is unchecked text.** `exclusions[].query` may be any KQL: `| summarize count()`, `| take 0`, `| project-away *`. Nothing checks that it only removes rows, so an "exclusion" can silently disable or reshape the rule. A fragment appended after a `summarize` references columns that no longer exist, which only the tenant finds out, at deploy.
3. **It cannot leave KQL.** A raw fragment cannot be compiled to SPL, Lucene or YARA-L, so the feature cannot be shared across platforms, and an exclusion written for Sentinel must be rewritten by hand for Defender's different table and column names.
4. **Tenant scoping is weak.** `tenant` is one name; excluding a host on three tenants takes three copies. A misspelled tenant matches nothing and nothing says so: the exclusion silently applies nowhere.
5. **`let` bindings collide.** All applicable exclusions share one `let` namespace, the last definition wins without a word, and nothing stops a binding from shadowing a name the base query declares. Non-scalar values are dropped silently.
6. **Tenant data lives in shared content.** A tenant's hostnames, accounts and subnets sit in the rule file, which is reviewed by every tenant's owners, rendered into the rule docs, and eligible for [sharing](../specs/sharing.md) when its status is shared. The same service account excluded from forty rules is forty edits.
7. **Exclusions rot.** There is no owner, no ticket, no expiry. An exclusion added during an incident in 2025 still hides the same host after it was rebuilt and reused. [RFC 0023](0023-backtesting-and-alert-budgets.md) already decided that an exception to a gate needs a reason, an owner and a mandatory expiry; exclusions to a detection deserve no less.
8. **Elastic's `exceptions` are not code.** The block references exception lists by id; their content lives in Kibana, unreviewed and unversioned, and must be created by hand on each space before deploy.
9. **Two compilers.** `opentide-compile::kql::compile_query` (used by deploy) and `opentide-kql::compile_kql_query` (used by analysis) differ: the second does not escape string `let` values and treats an empty `tenant` as a name, where the first treats it as "every tenant". The spec does not say which is right.

### Who is affected

- **Detection engineers** write the logic once and stop forking rules per tenant.
- **Tenant owners and MSSP customers** own their exclusions in their own files, with their own reviewers, without touching shared rules.
- **SOC leads** see every active exclusion, who owns it, when it expires and how many alerts it removes.
- **Auditors** get a list of every place where detection was deliberately weakened, with a reason.

## Detailed design

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/exclusions.md` (new) | The shared model: terminology, the `Exclusion` object, `match` semantics, operators, tenant resolution, composition order, lifecycle, the per-language compile tables, the native mappings, the diagnostics |
| `specs/objects/exclusion-1.0.md` (new) | The catalog object family `exclusion::1.0`: file shape, selectors, required keys |
| `specs/platforms/index.md` | `exclusions` joins the [shared platform block](../specs/platforms/index.md#shared-platform-block); a new **Exclusions** column in the capability matrix (`native`, `inline`, `unsupported`) |
| `specs/platforms/sentinel-1.0.md`, `microsoft-defender-1.0.md`, `defender-for-endpoint-1.0.md` | `SentinelExclusion` / `DefenderExclusion` become the shared `Exclusion`; `query` and `let` kept as the KQL `raw` form ([Compatibility](#11-compatibility-and-upgrade-path)) |
| the twelve other `specs/platforms/*-1.0.md` | an **Exclusions** section: the mode, the compile target, the operators supported, the native object and its ownership rules |
| `specs/platforms/elastic-1.0.md` | `exceptions` unchanged; `exclusions` compile into items of the rule's `rule_default` exception list |
| `specs/platforms/sysdig-1.1.md` | `exceptions` unchanged; `exclusions` compile into extra Falco exceptions, per tenant |
| `specs/platforms/bitdefender-1.0.md` | `exclusions` is `unsupported`; the refusal of GravityZone exclusion rules is unchanged |
| `specs/languages/*.md` | each language spec names its negated-filter form and its string escaping, which the compile tables reference |
| `specs/workspace.md` | `paths.objects.exclusion` (default `objects/exclusions/`); the policy table `[exclusions]` in `deployment.toml` |
| `specs/validation.md` | the `exclusion_*` codes ([Diagnostics](#9-diagnostics)) |
| `specs/deployment.md` | plan, dry run and `--json` rows for exclusions; the expiry rule at deploy; ownership of native objects |
| `specs/deployment-state.md` | bindings for native exclusion objects that carry a vendor id (Datadog suppression rules) |
| `specs/sharing.md` | catalog exclusions and tenant-scoped block exclusions are never exported |
| `fixtures/` | `fixtures/exclusions/` (catalog objects, valid and invalid), one compiled-query golden per inline language, one request golden per native platform |

Schema ids: the platform blocks stay `platform::<id>::1.0` (the change is additive; each block spec takes a minor version, as RFC 0021 did). The catalog is a new family, `exclusion::1.0`.

### 2. Terminology

| Term | Meaning |
|------|---------|
| **Exclusion** | A predicate that removes a rule's matches before they become alerts, on some tenants, for a stated reason. It never adds matches and never changes a match's fields. |
| **Suppression** | Deduplicating alerts over time (Sentinel `alert.suppression`, Elastic `suppression`, Exabeam `suppression`). Unchanged by this RFC and not an exclusion. |
| **Tuning** | A change to the base query that every tenant receives. Not an exclusion. |
| **Block exclusion** | An exclusion written in `configurations.<platform>.exclusions`. Travels with the rule. |
| **Catalog exclusion** | An `exclusion::1.0` object under `objects/exclusions/`. Selects rules; owned by whoever owns the file. |
| **Mode** | How a platform realises an exclusion: `native`, `inline` or `unsupported`. |
| **Applicable** | An exclusion is applicable to (rule, platform, tenant) when it selects the rule and platform, names the tenant or no tenant, and has not expired. |

### 3. The `Exclusion` object

The same object is used in a block's `exclusions` list and as the body of a catalog entry.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `id` | string | yes¹ | — | `^[a-z0-9][a-z0-9_-]{0,62}$`. Unique within the block, and unique across the catalog. Names the native object and the plan row. |
| `reason` | string | yes | — | Why the matches are expected. Never sent inline; sent as the native object's description or comment where one exists. |
| `owner` | string | policy | null | A team or person handle accountable for the exclusion. Required by the default catalog policy. |
| `ticket` | string | optional | null | A reference (URL or key) to the decision. |
| `created` | date | optional | null | `YYYY-MM-DD`. Informational. |
| `expires` | date | policy | null | `YYYY-MM-DD`, the last day it applies (inclusive, UTC). Required by the default catalog policy; see [Lifecycle](#7-lifecycle). |
| `tenants` | list[string] | optional | null | Configured tenant names. Omitted or empty: every tenant the rule reaches. |
| `match` | list[Condition] | one of² | — | All conditions hold (AND). |
| `raw` | string \| map[language, string] | one of² | — | A filter in the platform's language, appended as written ([Raw filters](#44-raw-filters)). |
| `let` | map[string, scalar] | optional | null | KQL only, with `raw`: `let` bindings, kept for compatibility. |
| `enabled` | boolean | optional | `true` | `false` keeps the exclusion in code without applying it. |

¹ A block exclusion without `id`, accepted for compatibility, receives `<index>` (its position, from 0) and the warning `exclusion_missing_id`.
² Exactly one of `match` and `raw` (`exclusion_shape`).

#### `match[]` (Condition)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `field` | string | yes | The field, as the platform's language names it (`DeviceName`, `process.name`, `@usr.name`, `$e.principal.hostname`, `proc.cmdline`). |
| one operator | see below | yes | Exactly one (`exclusion_condition_operator`). |
| `case` | `insensitive` \| `sensitive` | optional | Default `insensitive` where the language has both; see [Case](#43-case). |

| Operator | Value | Holds when the field … |
|----------|-------|------------------------|
| `is` | scalar | equals the value |
| `any` | list[scalar], non-empty | equals one of the values |
| `contains` | string | contains the value |
| `starts_with` | string | starts with the value |
| `ends_with` | string | ends with the value |
| `matches` | string | matches the regular expression (the language's own dialect) |
| `cidr` | string or list[string] | is an IP address within one of the ranges |
| `exists` | boolean | is present and non-empty (`true`) or absent or empty (`false`) |
| `in_list` | string | equals a value of a tenant-managed list ([Lists](#45-lists)) |

The operator keys follow the criteria style of the [Bitdefender block](../specs/platforms/bitdefender-1.0.md) (`field` with `is`, `contains`, `any`), so the workspace has one way to write a field predicate.

#### Semantics

For a rule `R` deployed to tenant `t` with applicable exclusions `E1 … En`, each the conjunction of its conditions, the deployed rule matches exactly when:

```text
R(event) and not (E1(event) or E2(event) or … or En(event))
```

The exclusions are combined into **one** negated disjunction per query, never one filter each, so that compiled size grows with the conditions, not with the number of `where` stages, and the result does not depend on their order.

### 4. Compiling an exclusion

#### 4.1 Modes per platform

| Platform | Default mode | Where it lands | Other mode allowed |
|----------|--------------|----------------|--------------------|
| `sentinel` | inline | KQL, after `query` | — |
| `microsoft_defender` | inline | KQL, after `query` | — |
| `splunk` | inline | SPL, after `query` | — |
| `sentinel_one` | inline | S1QL: `single_event.query`; with `correlation`, every `sub_queries[].query` | — |
| `crowdstrike` | inline | CQL, after the filter | — |
| `carbon_black_cloud` | inline | Lucene, `(<query>) AND NOT (…)` | — |
| `graylog` | inline | Graylog search syntax, `(<query>) AND NOT (…)` | — |
| `exabeam` | inline | EQL, every `sequences[].query` | — |
| `google_secops` | inline | YARA-L, the `events` section | — |
| `elastic` | **native** | items of the rule's `rule_default` exception list | inline for `esql` **(unverified)** |
| `sysdig` | **native** | Falco `exceptions` of the deployed rule | — |
| `datadog` | inline | Datadog search syntax, every `queries[].query` | native: a suppression rule with `data_exclusion_query` |
| `harfanglab` | unsupported | — (Sigma: native whitelist **(unverified)**) | — |
| `bitdefender` | unsupported | — | — |

A tenant chooses between the modes a platform allows with `exclusions_mode` in its `[tenants.setup]` table. A mode the platform does not allow is a configuration error.

An exclusion applicable to a block whose mode is `unsupported` fails `validate` with `exclusion_unsupported` and fails that tenant's deploy. It is never dropped silently.

#### 4.2 Inline: the compiled filter per language

Each language spec owns its string escaping (KQL's is `kql_string` today). The table gives the negated form and each operator's condition; `F` is the field, `v` the escaped value.

| Language | Negated filter appended | `is` | `any` | `contains` | `starts_with` / `ends_with` | `matches` | `cidr` | `exists: true` |
|----------|------------------------|------|-------|------------|-----------------------------|-----------|--------|----------------|
| KQL | `\| where not((E1) or (E2))` | `F =~ v` | `F in~ (v, …)` | `F contains v` | `F startswith v` / `F endswith v` | `F matches regex v` | `ipv4_is_in_any_range(F, v, …)` | `isnotempty(F)` |
| SPL | `\| search NOT ((E1) OR (E2))` | `F=v` | `F IN (v, …)` | `F=*v*` | `F=v*` / `F=*v` | `\| where NOT match(F, v)` ³ | `\| where NOT cidrmatch(v, F)` ³ | `F=*` |
| S1QL | `(<query>) AND NOT ((E1) OR (E2))` | `F = v` | `F in (v, …)` | `F contains v` | `F starts with` / `ends with` **(unverified)** | `F matches v` **(unverified)** | unsupported | `F exists` **(unverified)** |
| CQL (LogScale) | `\| !((E1) or (E2))` **(unverified)** | `F = v` | `in(field=F, values=[v, …])` | `F = *v*` | `F = v*` / `F = *v` | `F = /v/` | `cidr(F, subnet=[v, …])` | `F = *` |
| Lucene (CBC, Graylog) | `(<query>) AND NOT ((E1) OR (E2))` | `F:v` | `F:(v OR …)` | `F:*v*` | `F:v*` / `F:*v` | `F:/v/` | Graylog `F:"v"` on an IP field; CBC unsupported | `_exists_:F` |
| Kibana KQL | (native, see [4.6](#46-native-objects)) | | | | | | | |
| ES\|QL | `\| WHERE NOT ((E1) OR (E2))` | `TO_LOWER(F) == v` | `TO_LOWER(F) IN (v, …)` | `F LIKE "*v*"` | `F LIKE "v*"` / `"*v"` | `F RLIKE v` | `CIDR_MATCH(F, v, …)` | `F IS NOT NULL` |
| EQL (Exabeam) | `(<query>) AND NOT ((E1) OR (E2))` | `F = v` | `F IN (v, …)` | `contains(F, v)` | `startsWith` / `endsWith` | `F = /v/` | `CIDR(F, v)` **(unverified)** | `exists(F)` |
| YARA-L | a line `not ((E1) or (E2))` at the end of `events` | `F = v nocase` | `F = v nocase or …` | `strings.contains(F, v)` | `strings.starts_with` / `strings.ends_with` | `re.regex(F, v)` | `net.ip_in_range_cidr(F, v)` | `F != ""` |
| Datadog | `(<query>) -((E1) OR (E2))` | `F:v` | `F:(v OR …)` | `F:*v*` | `F:v*` / `F:*v` | unsupported | `CIDR(F, v)` | `F:*` |

³ `search` cannot express `matches` or `cidr`. An exclusion with such a condition is compiled whole, every condition of it, into a second stage, `| where NOT ((E3) OR …)`, using `match`, `cidrmatch`, `like` and `lower`. The split is by exclusion, never by condition: `not (E1 or E2 or E3)` is `not (E1 or E2) and not E3`, so the two stages are still the one disjunction.

An operator marked unsupported fails with `exclusion_operator_unsupported`, naming the platform and the operators it supports. A row marked **(unverified)** ships as unsupported until its probe passes.

For YARA-L, `field` MUST start with an event variable of the `events` section (`$e.principal.hostname`) (`exclusion_field_variable`). For Datadog and Exabeam, a condition applies to every query or sequence unless the exclusion sets `queries` (Datadog: query names) or `sequences` (Exabeam: sequence names), a platform-specific key listed in each platform spec.

#### 4.3 Case

`case: insensitive` is the default because detection fields (host names, account names, paths) are compared without case on most platforms and by most analysts. A language that cannot compare without case for an operator compiles the sensitive form only when the exclusion says `case: sensitive`; otherwise it fails with `exclusion_operator_unsupported`. The compile tables list the insensitive form; the sensitive forms (`==`, `in`, `contains_cs`, …) are in each language spec.

#### 4.4 Raw filters

`raw` keeps what Sentinel and Defender authors write today and covers what `match` cannot express (a join against a watchlist, a computed column). It is held to two checks:

1. **It is a filter.** The engine parses the compiled query and checks that the raw part only removes rows: KQL `where`, `filter`, `search`, and `join kind=leftanti`; SPL `search`, `where`, `regex`; a boolean term for Lucene, Datadog, S1QL and EQL; a boolean expression for YARA-L `events`. Anything else is `exclusion_not_a_filter` (error).
2. **It parses in place.** The query compiled for each tenant passes the platform's offline language check, as the base query does. A failure is reported on the exclusion's `id` and tenant, not on the rule.

`raw` as a string applies to the block's own language. In the catalog, which may select rules of several platforms, `raw` is a map from platform id to text; a selected platform with no entry skips the exclusion with `exclusion_no_match_for_platform` (warning).

`let` (KQL, with `raw` only) is kept with stricter rules: a name two applicable exclusions bind to different values, or that the base query declares, is `exclusion_let_conflict` (error); a value that is not a string, number or boolean is `exclusion_let_type` (error) instead of being dropped.

#### 4.5 Lists

`in_list: <name>` refers to a list the tenant manages on the platform, so that a value can be added between releases without a deploy. The tenant maps the name in its setup (`[tenants.setup.exclusion_lists]`), and the compiler emits the platform's own reference:

| Platform | List object | Compiled condition |
|----------|-------------|--------------------|
| `sentinel` | watchlist | `F in~ ((_GetWatchlist("name") \| project SearchKey))` |
| `splunk` | lookup | `[\| inputlookup name \| fields F]` inside the `NOT` |
| `elastic` | value list | entry `type: list` with the list's id |
| `google_secops` | reference list | `F in %name nocase` |
| `exabeam` | context table **(unverified)** | — |
| others | — | `exclusion_operator_unsupported` |

A list name the tenant does not map is `exclusion_unknown_list` (error). opentide never creates, reads or writes the list's values: the list is tenant data, outside the rule's lifecycle, and its use is shown in the plan.

#### 4.6 Native objects

Native mode writes a vendor object per (exclusion, rule, tenant). Its ownership rules are the same on each platform:

- The object is **owned by opentide**: its id or name carries the prefix `opentide-` and the exclusion `id`. Deploy creates, updates and deletes owned objects only. An object an analyst added in the console is never read, changed or removed.
- Removing an exclusion from code, or its expiry, deletes the owned object on the next deploy of the rule.
- `DISABLEMENT` leaves the objects in place; `DELETION` of the rule deletes them first.
- The object carries `reason` as its description or comment, and `expires` as the vendor expiry where the vendor has one.

| Platform | Object | Key fields | Vendor expiry |
|----------|--------|------------|---------------|
| `elastic` | exception list item in the rule's `rule_default` list (created with the rule if absent), `item_id: opentide-<id>` | `entries`: one `match` / `match_any` / `wildcard` / `exists` / `list` entry per condition, `operator: included`; `comments: [reason]` | `expire_time` |
| `sysdig` | Falco exception on the deployed rule, `name: opentide_<id>` | `fields`, `comps`, `values` (tuple form, one row) | none: deploy removes it |
| `datadog` (native mode) | suppression rule, `name: opentide-<rule uuid>-<id>`; its id kept in [deployment state](../specs/deployment-state.md) under `platforms.datadog.<tenant>.exclusions.<id>` | `rule_query: ruleId:<id>`, `data_exclusion_query`: the conditions, `description: reason` | `expiration_date` |

`exceptions` on Elastic and `exceptions` on Sysdig keep their meaning: lists or exceptions the author manages directly. They are not exclusions in the sense of this RFC (no tenant, no lifecycle) and stay as they are.

### 5. Where exclusions live

#### 5.1 On the block

`configurations.<platform>.exclusions` is a shared key of every block (list of `Exclusion`). A block exclusion is part of the rule: reviewed with it, versioned with it. It is the right place for an exclusion that is **detection knowledge** ("this technique is also used by the Windows Update agent, here is how to tell") and for an exclusion of one tenant that the rule's owners accept to carry.

A block exclusion with no `tenants` is the base query's own tuning in a reviewable, measurable form; sharing exports it ([Sharing](#8-sharing-and-docs)).

#### 5.2 In the catalog

An `exclusion::1.0` object is a YAML file under `paths.objects.exclusion` (default `objects/exclusions/`). It is the right place for **tenant knowledge**: it can live in a directory the tenant's owners review (`CODEOWNERS`), it is never exported, and one entry can select many rules.

```yaml
schema: exclusion::1.0
id: fabrikam-vuln-scanner
reason: The Qualys scanner probes every host weekly from 10.20.0.0/24.
owner: fabrikam-soc
ticket: https://tickets.example/FAB-3121
created: 2026-12-04
expires: 2027-03-31
tenants: [fabrikam]
rules:                      # selectors; a rule is selected when every given selector matches it
  platforms: [sentinel, microsoft_defender, splunk]
  tags: [network-scan, discovery]
  # uuids: [...]  objectives: [...]
match:
  sentinel:
    - field: SourceIP
      cidr: 10.20.0.0/24
  microsoft_defender:
    - field: RemoteIP
      cidr: 10.20.0.0/24
  splunk:
    - field: src_ip
      cidr: 10.20.0.0/24
```

In the catalog, `match` (and `raw`) is a map from platform id to conditions, because field names are not portable between platforms. A selected platform with no entry is skipped with `exclusion_no_match_for_platform` (warning).

Selectors:

| Key | Type | Selects a rule whose … |
|-----|------|------------------------|
| `uuids` | list[uuid] | `metadata.uuid` is listed |
| `objectives` | list[uuid] | objective is listed |
| `tags` | list[string] | tags include one of these |
| `platforms` | list[platform id] | block for that platform exists and is enabled |

At least one of `uuids`, `objectives` and `tags` is required (`exclusion_selector_empty`): a catalog exclusion that would apply to every rule of a platform is a tenant-wide vendor setting, not an exclusion. A catalog entry that selects no rule is `exclusion_selects_nothing` (warning).

#### 5.3 Composition

For one (rule, platform, tenant), the applicable exclusions are the block's, then the catalog's, each in `id` order. Ids are unique across both: a catalog id equal to a block id of a selected rule is `exclusion_duplicate_id` (error). The order changes nothing in the compiled meaning ([Semantics](#semantics)); it fixes the compiled text, so that goldens and diffs are stable.

### 6. Tenants

- Every name in `tenants` MUST be a tenant configured for that platform in the merged configuration. An unknown name is `exclusion_unknown_tenant` (error), naming the configured tenants. Today's silent no-op on a typo is the bug this closes.
- The legacy key `tenant` (one string) is read as `tenants: [<name>]`. Setting both is `exclusion_shape`. An empty string, or `null`, means every tenant (the deploy compiler's behaviour today, now normative).
- A preview or dry run with no tenant compiles for the [preview tenant](../specs/deployment.md): exclusions scoped to a tenant do not apply, those with no tenant do.
- An exclusion applies only where the rule deploys: it cannot widen the block's own `tenants`.

### 7. Lifecycle

`deployment.toml` gains a policy table. The defaults:

```toml
[exclusions]
require_owner   = { catalog = true,  block = false }
require_expiry  = { catalog = true,  block = false }
max_lifetime    = "365d"      # expires - today, at validate; null for no limit
warn_before     = "14d"       # exclusion_expiring from this many days before expires
on_expiry       = "drop"      # drop | keep
```

- `validate` reports `exclusion_expiring` (warning) inside `warn_before`, and `exclusion_expired` (error) after `expires`. A pull request that does not touch the exclusion still fails, by design: someone renews it, with a reason, or removes it.
- With `on_expiry = "drop"` (default), deploy does not apply an expired exclusion: the rule's next deploy re-arms the detection. `keep` applies it and warns; it exists for a workspace that adopts the policy on a backlog of exclusions without dates.
- An inline exclusion only stops applying when the rule is redeployed. `opentide exclusions expire` selects the rules with an exclusion that expired since its last deploy, for a scheduled CI job to deploy. Native exclusions with a vendor expiry stop on the vendor's side as well.
- `max_lifetime` bounds `expires` to a horizon; `exclusion_lifetime` (error) above it.

### 8. Sharing and docs

- [Sharing](../specs/sharing.md) MUST NOT export a catalog exclusion, and MUST strip from a shared rule every block exclusion that sets `tenants`. Block exclusions without `tenants` are detection logic and are shared.
- Generated rule docs list block exclusions without `tenants` in full, and for tenant-scoped ones only their count per tenant. Catalog exclusions appear in the docs of the workspace they live in, never in exported docs.

### 9. Diagnostics

| Code | Level | Trigger | Example |
|------|-------|---------|---------|
| `exclusion_shape` | error | neither or both of `match` and `raw`; both `tenant` and `tenants`; an unknown key | `{reason: x}` |
| `exclusion_missing_id` | warning | a block exclusion with no `id` | `{reason: x, raw: '\| where a'}` |
| `exclusion_duplicate_id` | error | an id repeated in a block, in the catalog, or between them for one rule | two `id: scanner` |
| `exclusion_condition_operator` | error | a condition with no operator or with two | `{field: A, is: x, any: [y]}` |
| `exclusion_operator_unsupported` | error | an operator the platform's language cannot compile (in that case) | `cidr` on `carbon_black_cloud` |
| `exclusion_unsupported` | error | an exclusion applicable to a platform whose mode is `unsupported` | any exclusion on `bitdefender` |
| `exclusion_not_a_filter` | error | a `raw` part that does more than remove rows | `raw: '\| summarize count()'` |
| `exclusion_query` | error | the query compiled for a tenant fails the language check | `raw: '\| where ('` |
| `exclusion_field_variable` | error | a YARA-L field without an event variable of `events` | `field: principal.hostname` |
| `exclusion_field_unknown` | warning | a field the platform's field catalogue, or the rule's log source `columns` ([RFC 0013](0013-visibility-logsource-is-a-dataset.md)), does not have | `field: DevcieName` |
| `exclusion_field_not_in_output` | warning | inline, a field the language analysis knows is not in the query's output (after `summarize`, `stats`, `project`) | `field: AccountName` after `summarize by DeviceName` |
| `exclusion_let_conflict` | error | a `let` name bound twice with different values, or declared by the base query | two `let: {x: …}` |
| `exclusion_let_type` | error | a `let` value that is not a string, number or boolean | `let: {x: [1]}` |
| `exclusion_unknown_tenant` | error | a tenant name not configured for the platform | `tenants: [fabrikma]` |
| `exclusion_unknown_list` | error | `in_list` names a list the tenant does not map | `in_list: allowlist` |
| `exclusion_selector_empty` | error | a catalog entry with no `uuids`, `objectives` or `tags` | `rules: {platforms: [splunk]}` |
| `exclusion_selects_nothing` | warning | a catalog entry that selects no rule | `tags: [no-such-tag]` |
| `exclusion_no_match_for_platform` | warning | a selected platform has no `match` or `raw` entry in a catalog object | `match: {sentinel: …}` selecting a Splunk rule |
| `exclusion_missing_owner` | error | policy requires `owner` | catalog entry without `owner` |
| `exclusion_missing_expiry` | error | policy requires `expires` | catalog entry without `expires` |
| `exclusion_lifetime` | error | `expires` beyond `max_lifetime` | `expires: 2030-01-01` |
| `exclusion_expiring` | warning | `expires` within `warn_before` | — |
| `exclusion_expired` | error | `expires` is past | — |

Each code gets a page under `diagnostics/`, as the other codes do.

### 10. Commands, plan and `--json`

- **Plan and dry run.** Each (rule, tenant) row gains `exclusions: [{id, source: block|catalog, mode, status: applied|expired|disabled|skipped, reason}]`. A dry run shows the compiled query for each tenant whose query differs from the base (today's behaviour for Sentinel and Defender, extended), and for native mode the object it would write.
- **`opentide exclusions list`** prints every exclusion with its source, tenants, owner, expiry and the rules it applies to. `--expiring 30d`, `--expired`, `--tenant`, `--rule`, `--owner`; `--json`.
- **`opentide exclusions expire`** prints, or with `--deploy` deploys, the rules whose exclusions expired since they were last deployed ([Lifecycle](#7-lifecycle)).
- **`opentide exclusions explain <rule> --tenant t`** prints the base query, each applicable exclusion, and the compiled result.
- **Backtest** ([RFC 0023](0023-backtesting-and-alert-budgets.md)) runs per tenant with exclusions compiled in, and reports per exclusion the alerts it removed over the window. An exclusion that removed nothing over the window is reported as `stale`, a candidate for removal.
- **MCP** `list_exclusions` and `explain_exclusions`; the authoring skill learns to propose an exclusion instead of editing the base query.

### 11. Compatibility and upgrade path

| Today | After | Action |
|-------|-------|--------|
| Sentinel / Defender `exclusions[]` with `query`, `reason`, `tenant`, `let` | `query` is read as `raw`, `tenant` as `tenants` | None: compiles to the same text, byte for byte, except the escaping fix of [Motivation 9](#problems). `opentide migrate` rewrites to `raw` and `tenants` and adds `id`. |
| an exclusion with a misspelled `tenant` | `exclusion_unknown_tenant` | Fix the name. This is the one change an existing workspace sees fail. |
| a `let` value that is a list or map | `exclusion_let_type` | Make it a string, or move it to `match`. |
| Elastic `exceptions` | unchanged | — |
| Sysdig `exceptions` | unchanged | — |
| a raw fragment that is not a filter | `exclusion_not_a_filter` | Move the logic into `query`: it was never an exclusion. |

The two KQL compilers become one: `opentide-compile` keeps the compiler, the analysis calls it, and `opentide-kql::compile_kql_query` is removed.

Rollout, each step shippable alone:

1. The shared model, `id`, `tenants`, lifecycle keys and the tenant check on Sentinel and Defender, with `raw` only (no new platform).
2. `match` on Sentinel and Defender (KQL), and the `exclusion_*` codes in `validate`.
3. Inline on SPL, Lucene (CBC, Graylog), ES\|QL, Datadog, YARA-L, EQL, CQL, S1QL, each with its compiled-query goldens, as its **(unverified)** rows are probed.
4. Native on Elastic and Sysdig; Datadog native mode.
5. The catalog (`exclusion::1.0`), selectors, sharing and docs rules.
6. `opentide exclusions`, MCP tools, backtest per-exclusion counts.

### 12. Test plan

- **Compiler goldens.** For every inline language: one golden per operator, `case`, a two-exclusion disjunction, an exclusion with three conditions, and an escaping case per language (quotes, backslashes, wildcards, newlines). Each compiled query also passes the language's offline check.
- **Equivalence.** For KQL, SPL and ES\|QL, a property test evaluates `base and not (E1 or … or En)` over generated rows in a reference evaluator and the compiled query over the same rows through the analysis engine's evaluator where one exists, and compares.
- **Native.** Request goldens for the Elastic item, the Falco exception and the Datadog suppression rule; a cassette test per platform for create, update, delete on removal, untouched console-created objects, and `DELETION` of the rule.
- **Compatibility.** Every existing Sentinel and Defender fixture compiles to the same text as today, except the `let`-escaping case, which gets its own regression test.
- **Diagnostics.** One invalid fixture per code under `fixtures/invalid/`, checked by `scripts/validate.py`.
- **Lifecycle.** A clock-injected test for `exclusion_expiring`, `exclusion_expired`, `on_expiry = drop` and `keep`, and `exclusions expire`.
- **Sharing.** A MISP export of a rule with a tenant-scoped exclusion and a selected catalog exclusion contains neither.

## Drawbacks

- **More surface.** A shared object, a new object family, a policy table, twenty-three codes and a command. The single `raw` fragment was simple; this is not.
- **Inline expiry needs a redeploy.** Inline exclusions only stop when the rule is redeployed; the `exclusions expire` job is one more thing to schedule.
- **Native ownership is new state.** Owned Elastic items and Datadog suppression rules are objects opentide must find, compare and delete, with the drift questions that brings.
- **Per-platform `match` in the catalog.** Field names are not portable, so a catalog entry for three platforms states its condition three times. A portable form needs a field vocabulary this RFC does not define.
- **Mandatory expiry is friction.** Some exclusions are permanent (a domain controller is always a domain controller). The policy allows `null` for block exclusions and a long `max_lifetime`; teams still have to renew.

## Alternatives

- **Keep `exclusions` KQL-only and add a raw fragment per platform.** Cheapest; repeats problems 2, 3, 5 and 6 on twelve more platforms, and cannot be checked or measured.
- **A portable predicate over a common field vocabulary (ECS or OCSF names).** Lets one catalog entry cover every platform. Rejected for this RFC: opentide has no field vocabulary per platform, and a wrong mapping silently excludes nothing. It is a natural follow-up once log source `columns` ([RFC 0013](0013-visibility-logsource-is-a-dataset.md)) carry a normalised name.
- **Entity-based exclusions** (`entity: {kind: host, value: build-agent-01}`) resolved through each rule's entity mappings. Attractive for the common case; only Sentinel, Defender and Elastic declare entities on the block today. Left for a later RFC.
- **Native everywhere.** Most platforms have no per-rule exception object; tenant-wide suppressions (Defender alert tuning, Splunk notable suppressions, SecOps rule exclusions for curated detections, SentinelOne exclusions) act on all rules and are vendor settings, not rule content.
- **Exclusions in tenant TOML.** Keeps tenant data in configuration. Rejected: configuration is not reviewed or validated as objects are, has no docs or lifecycle, and would mix secrets with detection content.
- **Silently skip unsupported platforms.** Rejected by the platform spec rule that a missing capability is reported, never faked ([platforms](../specs/platforms/index.md#requirements)).

## Unresolved questions

| Question | Position taken | Probe |
|----------|----------------|-------|
| Do Elastic ES\|QL rules accept exception lists? | inline for `esql` until confirmed | create an ES\|QL rule with a `rule_default` list on Kibana 8.x and 9.x and check the alerts |
| Does LogScale CQL accept `!( … or … )` around a compound filter? | unsupported until confirmed; per-condition negation only | run the compiled filter in a Next-Gen SIEM correlation rule preview |
| Which S1QL operators exist for `starts with`, `ends with`, regex and existence in STAR rules? | unsupported until confirmed | compile each against Deep Visibility on a test console |
| Can a HarfangLab whitelist be scoped to one Sigma rule through the API, with criteria? | `unsupported` | read the `WhitelistRule` API schema on a test instance |
| Can a GravityZone exclusion rule be limited to one custom detection rule? | `unsupported` | create an exclusion rule with a `detection` filter and test |
| Exabeam context tables as `in_list` | unsupported | check Exabeam's rule query for context-table lookups |
| Should `on_expiry = "drop"` be the default for existing workspaces? | yes for the catalog; `keep` for block exclusions written before the upgrade (no `expires`) | review with MSSP users |
| Should `exclusion_field_unknown` be an error where the field catalogue is complete (Falco)? | warning everywhere at first | count false positives on the corpus |
| Should the catalog live in a separate repository for an MSSP customer? | out of scope: the configuration's parent-instance layering may carry it | — |

## References

- [specs/platforms/sentinel-1.0.md](../specs/platforms/sentinel-1.0.md#exclusions-sentinelexclusion), [microsoft-defender-1.0.md](../specs/platforms/microsoft-defender-1.0.md#exclusions-defenderexclusion) — today's exclusions
- [specs/platforms/elastic-1.0.md](../specs/platforms/elastic-1.0.md#exceptions-elasticexceptions), [sysdig-1.1.md](../specs/platforms/sysdig-1.1.md#exceptions-sysdigexception), [bitdefender-1.0.md](../specs/platforms/bitdefender-1.0.md) — vendor-native exceptions
- opentidehq/opentide `crates/opentide-compile/src/kql.rs` (`compile_query`), `crates/opentide-kql/src/lib.rs` (`compile_kql_query`) — the two KQL compilers
- Elastic, "Rule exceptions" and the Exception lists API (`expire_time`, `rule_default`, value lists)
- Falco, "Rule exceptions" (`fields`, `comps`, `values`)
- Datadog, "Suppressions" API (`/api/v2/security_monitoring/configuration/suppressions`: `rule_query`, `suppression_query`, `data_exclusion_query`, `expiration_date`)
- Microsoft, "Watchlists in Microsoft Sentinel" (`_GetWatchlist`)
- Google, YARA-L 2.0 reference lists and functions (`net.ip_in_range_cidr`, `re.regex`)
