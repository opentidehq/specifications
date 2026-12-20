# RFC 0025: Exclusions on every platform

- **RFC:** 0025
- **Title:** Exclusions on every platform
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-04
- **Revised:** 2026-12-18; 2026-12-20, the language server validates the compiled result ([9](#9-the-language-server)). The first draft made exclusions an object family (`exclusion::1.0` under `objects/exclusions/`) with a policy table, nine operators, per-platform compile modes chosen by tenant, and `validate` failing every pull request once a date passed. This revision drops the object family for one configuration file, cuts the contract to five operators and one entry shape, and moves the calendar out of `validate` into deploy and a nightly hygiene job ([Revision notes](#revision-notes)).
- **Issue:** [opentidehq/specifications#120](https://github.com/opentidehq/specifications/issues/120)
- **Related:** [RFC 0021](0021-defender-graph-beta-detection-rules.md) (Defender `exclusions`), [RFC 0007](0007-elastic-security-platform.md) (Elastic `exceptions`), [RFC 0014](0014-sysdig-falco-platform.md) (Falco `exceptions`), [RFC 0016](0016-bitdefender-gravityzone-platform.md) (GravityZone exclusion rules refused), [RFC 0023](0023-backtesting-and-alert-budgets.md) (budget exceptions with a mandatory expiry; per-tenant backtests), [RFC 0024](0024-drift-detection.md) (the nightly drift job), [RFC 0026](0026-typed-tenant-modifiers.md) (the `conditions` guard), [RFC 0005](0005-sharing-system.md) (what sharing exports)
- **Implementation:** opentidehq/opentide, to be tracked once accepted: the exclusion model and its reader in `opentide-schema`, the per-language compilers in `opentide-compile`, the native writers in `opentide-connectors`, the variants and `opentide/compiledExclusions` in `opentide-lsp`, `opentide exclusions`, the hygiene job in `opentide setup ci`, MCP `list_exclusions`
- **Status note (2026-12-18):** not started; no opentide implementation.

This RFC is a **draft**. It changes no spec, fixture or schema. On acceptance, the specs it names in [Affected specs](#1-affected-specs) land with their fixtures, `SPECS.md` and `CHANGELOG.md`.

Vendor research was done on 2026-12-04 against the fourteen platform specs in `specs/platforms/`, opentide's KQL exclusion compiler (`crates/opentide-compile/src/kql.rs`, `crates/opentide-kql/src/lib.rs`) and the vendors' public API references. A vendor fact the public sources did not settle is marked **(unverified)** and listed, with the probe that settles it, in [Unresolved questions](#unresolved-questions).

## Summary

Sentinel and Defender blocks carry `exclusions`: KQL fragments, each optionally scoped to one tenant, that deploy appends to the rule's query. The idea is right: the detection logic stays one shared text, and what one tenant considers normal (its build agent, its scanner, its admin's service account) is kept apart from it, named and explained. The twelve other platforms have nothing comparable, and the KQL design cannot spread to them.

This RFC makes exclusions one small contract that every platform compiles:

1. **One entry shape, two homes.** An exclusion is a name, a reason, an owner, an expiry, and a `match`: a list of conditions, each a field and one of five operators. It lives either **in the rule**, in `configurations.<platform>.exclusions`, or **in `exclusions.toml`**, one configuration file beside `backtest.toml` and `drift.toml` that targets rules by `rules`, `flags`, `tenants` and `status`, with the guard [modifiers](../specs/modifiers.md) already use. There is no exclusion object family.
2. **Compiled per platform, never appended as text.** Each platform has one fixed mode: **inline** (a negated filter compiled into the query, escaped by the engine), **native** (the vendor's per-rule exception object: Elastic exception items, Falco exceptions) or **unsupported** (an error, never a silent drop). The raw KQL fragment of today survives only in the rule, as `raw`, checked to be a filter.
3. **Expiry is enforced by deploy, and a nightly job makes it happen on time.** An exclusion applies while the deploy's date is on or before `expires`. Deploy records in deployment state which exclusions it applied and until when. The nightly **exclusions hygiene** job reads that record, redeploys every rule still carrying an expired exclusion (re-arming the detection within a day), opens one issue listing what expires soon by owner, and opens one pull request deleting the expired entries. `validate` never fails a pull request because the calendar moved.
4. **Checked as deployed, in the editor.** The language server compiles each rule's final query per distinct set of applicable exclusions and validates that text, reporting a fault on the exclusion that caused it. The plan, the dry run and `--json` show, per rule and tenant, which exclusions apply, from where, until when, and the compiled query or native object.

In a rule, the exclusion travels with the detection:

```yaml
configurations:
  sentinel:
    flags: [noisy-build]
    query: |
      DeviceProcessEvents
      | where ProcessCommandLine has "-EncodedCommand"
    exclusions:
      - name: build-agents-encoded-ps
        reason: The build agents run encoded PowerShell on purpose.
        owner: detection-engineering
        expires: 2027-06-30
        tenants: [fabrikam]
        match:
          - field: DeviceName
            is: [build-agent-01, build-agent-02]
          - field: InitiatingProcessAccountName
            is: svc_build
```

In `exclusions.toml`, one entry tunes every rule it targets:

```toml
[[exclusions]]
name = "fabrikam-qualys-scanner"
reason = "The Qualys scanner probes every host weekly from 10.20.0.0/24."
owner = "fabrikam-soc"
ticket = "FAB-3121"
expires = 2027-03-31

[exclusions.conditions]
tenants = ["fabrikam"]
flags = ["network-scan"]

[[exclusions.match.sentinel]]
field = "SourceIP"
cidr = "10.20.0.0/24"

[[exclusions.match.splunk]]
field = "src_ip"
cidr = "10.20.0.0/24"
```

Deployed to `fabrikam` on or before 2027-06-30, the Sentinel query sent is:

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
2. **The KQL fragment is unchecked text.** `exclusions[].query` may be any KQL: `| summarize count()`, `| take 0`, `| project-away *`. Nothing checks that it only removes rows, so an "exclusion" can silently disable or reshape the rule.
3. **It cannot leave KQL.** A raw fragment cannot be compiled to SPL, Lucene or YARA-L.
4. **Tenant scoping is weak.** `tenant` is one name; a misspelled tenant matches nothing and nothing says so.
5. **`let` bindings collide.** All applicable exclusions share one `let` namespace, the last definition wins without a word, and non-scalar values are dropped silently.
6. **Tenant data lives in shared content.** A tenant's hostnames, accounts and subnets sit in the rule file, reviewed by every tenant's owners and eligible for [sharing](../specs/sharing.md). The same scanner excluded from forty rules is forty edits.
7. **Exclusions rot.** There is no owner and no expiry. An exclusion added during an incident in 2025 still hides the same host after it was rebuilt and reused. And a date alone does not help: an inline exclusion is compiled into the query on the tenant, so it stops applying only when someone redeploys the rule.
8. **Two compilers.** `opentide-compile::kql::compile_query` (deploy) and `opentide-kql::compile_kql_query` (analysis) differ: the second does not escape string `let` values and treats an empty `tenant` as a name, where the first treats it as "every tenant".

### Who is affected

- **Detection engineers** write the logic once and stop forking rules per tenant.
- **Tenant owners and MSSP customers** own their exclusions in one file, with their own reviewers (`CODEOWNERS` on `exclusions.toml`), without touching shared rules.
- **SOC leads** see every active exclusion, who owns it, when it expires, and get told before it does.
- **Auditors** get one list of every place where detection was deliberately weakened, with a reason and an end date that is actually enforced.

## Detailed design

### 1. Affected specs

| Path | Change |
|------|--------|
| `specs/exclusions.md` (new) | The contract: the entry, `match` and its operators, the two homes, targeting, composition, the per-language compile tables, the native mappings, expiry, the hygiene job, the codes. `exclusions.policy::1.0` for the file. |
| `specs/platforms/index.md` | `exclusions` joins the [shared platform block](../specs/platforms/index.md#shared-platform-block); an **Exclusions** column in the capability matrix (`inline`, `native`, `unsupported`) |
| `specs/platforms/sentinel-1.0.md`, `microsoft-defender-1.0.md`, `defender-for-endpoint-1.0.md` | `SentinelExclusion` / `DefenderExclusion` become the shared entry; `query` and `let` kept as `raw` ([Compatibility](#11-compatibility-and-upgrade-path)) |
| the twelve other `specs/platforms/*-1.0.md` | an **Exclusions** section: the mode, where the filter lands, the operators supported |
| `specs/platforms/elastic-1.0.md`, `sysdig-1.1.md` | `exceptions` unchanged; `exclusions` compile into owned native items ([4.4](#44-native-objects)) |
| `specs/languages/*.md` | each language spec names its negated-filter form and its string escaping |
| `specs/configuration.md` | `exclusions.toml` in the overridable files, merged entry by entry on `name` like `backtest.toml`; the hygiene job's `setup ci` options |
| `specs/workspace.md` | the **Exclusions hygiene job**, beside the drift job |
| `specs/deployment.md` | the date rule at deploy; plan, dry run and `--json` rows |
| `specs/deployment-state.md` | the applied exclusions per rule and tenant ([7.2](#72-deployment-state-records-what-was-applied)) |
| `specs/drift.md` | an expired exclusion still on the tenant is drift with cause `exclusion_expired` |
| `specs/sharing.md` | tenant-scoped block exclusions stripped; `exclusions.toml` is configuration and never exported |
| `specs/validation.md` | the `exclusion_*` codes ([Diagnostics](#10-diagnostics)) |
| `fixtures/` | `fixtures/exclusions/` (valid and invalid `exclusions.toml` and block entries), one compiled-query golden per inline language, one request golden per native platform, one deployment-state shard with applied exclusions |

Schema ids: the platform blocks stay `platform::<id>::1.0` (an additive key; each block spec takes a minor version, as RFC 0021 did). The file is `exclusions.policy::1.0`, named like `drift.policy::1.0` and `backtest.policy::1.0`. No object family is added.

### 2. Terminology

| Term | Meaning |
|------|---------|
| **Exclusion** | A predicate that removes a rule's matches before they become alerts, on some tenants, for a stated reason, until a date. It never adds matches and never changes a match's fields. |
| **Rule exclusion** | An entry in `configurations.<platform>.exclusions`. Reviewed and versioned with the rule. |
| **Workspace exclusion** | An `[[exclusions]]` entry of `.opentide/configurations/exclusions.toml`. Targets rules through `conditions`. |
| **Applicable** | An exclusion is applicable to (rule, platform, tenant, date) when it targets the rule, has a `match` for the platform, reaches the tenant, is `enabled`, and the date is on or before `expires`. |
| **Mode** | How a platform realises an exclusion: `inline`, `native` or `unsupported`. Fixed per platform. |
| **Suppression** | Deduplicating alerts over time (Sentinel `alert.suppression`, Elastic `suppression`). Not an exclusion; unchanged. |

### 3. The entry

One shape for both homes. The two differ only in how they target ([5](#5-where-exclusions-live)).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | `^[a-z0-9][a-z0-9_-]{0,62}$`. Unique in its home; unique per (rule, platform) across both homes ([5.3](#53-composition)). Names the plan row, the native object and the state record. |
| `reason` | string | yes | Why the matches are expected. Never sent inline; sent as the native object's description where one exists. |
| `owner` | string | yes | A team or person accountable for it. The hygiene job groups its notices by owner. |
| `expires` | date | yes, but see below | `YYYY-MM-DD`, the last day it applies, inclusive, in UTC. At most `max_lifetime` after the day it is added or changed ([7.1](#71-dates)). |
| `ticket` | string | optional | A reference (URL or key) to the decision. |
| `enabled` | boolean | optional, default `true` | `false` keeps the entry without applying it. |
| `match` | list of conditions | yes² | All conditions hold (AND). |
| `raw` | string | rule only² | A filter in the block's language ([4.3](#43-raw-filters)). |
| `let` | map[string, scalar] | rule only, KQL, with `raw` | `let` bindings, kept for compatibility. |

`expires` may be left out of a **rule exclusion with no `tenants`** and only there. Such an exclusion is detection knowledge ("the Windows Update agent does this too, here is how to tell it apart"), part of the rule's logic for every tenant, and is reviewed as the query is. Every tenant-scoped rule exclusion and every workspace exclusion has an expiry.

² A rule exclusion has exactly one of `match` and `raw`. A workspace exclusion has `match` only: a fragment in one language cannot serve several platforms.

#### Conditions

A condition is a `field` and exactly one operator.

| Operator | Value | Holds when the field … |
|----------|-------|------------------------|
| `is` | scalar, or a non-empty list of scalars | equals the value, or one of them |
| `contains` | string | contains the value |
| `starts_with` | string | starts with the value |
| `ends_with` | string | ends with the value |
| `cidr` | string, or a non-empty list of strings | is an IP address within one of the ranges |

`field` is written as the platform's language names it (`DeviceName`, `src_ip`, `process.name`, `@usr.name`, `$e.principal.hostname`, `proc.cmdline`). Comparisons are **case-insensitive** on every platform; a platform that cannot compare an operator without case refuses that operator (`exclusion_operator_unsupported`) instead of compiling a narrower filter.

That is the whole predicate language. Regular expressions, existence tests, negated conditions and tenant-managed lists are left out on purpose: each has a dialect per vendor, and an exclusion that excludes more or less than its author read is worse than no exclusion. A need beyond the five operators is a rule exclusion with `raw`, in the one language the author is reading.

#### Meaning

For a rule `R` deployed to tenant `t` on date `d`, with applicable exclusions `E1 … En`, each the conjunction of its conditions, the deployed rule matches exactly when:

```text
R(event) and not (E1(event) or E2(event) or … or En(event))
```

The exclusions are compiled into **one** negated disjunction per query, so that the result does not depend on their order and the compiled size grows with conditions, not with entries.

### 4. Compiling an exclusion

#### 4.1 Modes per platform

| Platform | Mode | Where it lands |
|----------|------|----------------|
| `sentinel` | inline | KQL, after `query` |
| `microsoft_defender` | inline | KQL, after `query` |
| `splunk` | inline | SPL, after `query` |
| `sentinel_one` | inline | S1QL: `single_event.query`; with `correlation`, every `sub_queries[].query` |
| `crowdstrike` | inline | CQL, after the filter |
| `carbon_black_cloud` | inline | Lucene, `(<query>) AND NOT (…)` |
| `graylog` | inline | Graylog search syntax, `(<query>) AND NOT (…)` |
| `exabeam` | inline | every `sequences[].query` |
| `google_secops` | inline | YARA-L, the `events` section |
| `datadog` | inline | Datadog search syntax, every `queries[].query` |
| `elastic` | native | items of the rule's `rule_default` exception list; `esql` rules inline until probed **(unverified)** |
| `sysdig` | native | Falco `exceptions` of the deployed rule |
| `harfanglab` | unsupported | — (a per-rule Sigma whitelist **(unverified)**) |
| `bitdefender` | unsupported | — |

One mode per platform, not a tenant choice: two modes for one platform would mean two behaviours to test, document and explain on expiry. Inline is the default because it needs no vendor object and no state of its own. Native is used only where the vendor has a per-rule object that shows the exclusion to the analyst in the console.

An applicable exclusion on an `unsupported` platform fails `validate` with `exclusion_unsupported` and fails that tenant's deploy. A workspace exclusion whose `match` names an unsupported platform fails the same way. It is never dropped silently.

#### 4.2 Inline: the compiled filter per language

Each language spec owns its string escaping (KQL's is `kql_string` today). `F` is the field, `v` the escaped value, `E1`, `E2` the compiled exclusions.

| Language | Negated filter | `is` | `is` (list) | `contains` | `starts_with` / `ends_with` | `cidr` |
|----------|----------------|------|-------------|------------|-----------------------------|--------|
| KQL | `\| where not((E1) or (E2))` | `F =~ v` | `F in~ (v, …)` | `F contains v` | `F startswith v` / `F endswith v` | `ipv4_is_in_any_range(F, v, …)` |
| SPL | `\| search NOT ((E1) OR (E2))`; with `cidr`, that exclusion in `\| where NOT (…)` ³ | `F=v` | `F IN (v, …)` | `F=*v*` | `F=v*` / `F=*v` | `cidrmatch(v, F)` ³ |
| S1QL | `(<query>) AND NOT ((E1) OR (E2))` | `F = v` | `F in (v, …)` | `F contains v` | **(unverified)** | unsupported |
| CQL (LogScale) | `\| !((E1) or (E2))` **(unverified)** | `F = v` | `in(field=F, values=[v, …])` | `F = *v*` | `F = v*` / `F = *v` | `cidr(F, subnet=[v, …])` |
| Lucene (CBC, Graylog) | `(<query>) AND NOT ((E1) OR (E2))` | `F:v` | `F:(v OR …)` | `F:*v*` | `F:v*` / `F:*v` | Graylog `F:"v"` on an IP field; CBC unsupported |
| ES\|QL | `\| WHERE NOT ((E1) OR (E2))` | `TO_LOWER(F) == v` | `TO_LOWER(F) IN (v, …)` | `TO_LOWER(F) LIKE "*v*"` | `LIKE "v*"` / `"*v"` | `CIDR_MATCH(F, v, …)` |
| Exabeam | `(<query>) AND NOT ((E1) OR (E2))` | `F = v` | `F IN (v, …)` | `contains(F, v)` | `startsWith` / `endsWith` | **(unverified)** |
| YARA-L | a line `not ((E1) or (E2))` at the end of `events` | `F = v nocase` | `(F = v nocase or …)` | `strings.contains(strings.to_lower(F), v)` | `strings.starts_with` / `strings.ends_with` on `to_lower` | `net.ip_in_range_cidr(F, v)` |
| Datadog | `(<query>) -((E1) OR (E2))` | `F:v` | `F:(v OR …)` | `F:*v*` | `F:v*` / `F:*v` | `CIDR(F, v)` |

Values compared without case are lowered by the compiler where the language compares lowered text (ES\|QL, YARA-L string functions); Lucene and Datadog compare as the field is indexed, which on keyword fields is the vendor's own normalisation, stated in each platform spec.

³ `search` cannot express `cidr`. An exclusion with a `cidr` condition is compiled whole into a second stage, `| where NOT ((E3) OR …)`, using `cidrmatch` and `lower`. The split is by exclusion, never by condition: `not (E1 or E2 or E3)` is `not (E1 or E2) and not E3`.

A row marked **(unverified)** ships as `exclusion_operator_unsupported` until its probe passes. For YARA-L, `field` MUST start with an event variable of the `events` section (`exclusion_field`). For Datadog and Exabeam, the filter goes into every query or sequence of the rule.

Every compiled query passes the platform's offline language check, as the base query does. A failure is `exclusion_query`, reported on the exclusion's `name` and the tenant, not on the rule.

#### 4.3 Raw filters

`raw` keeps what Sentinel and Defender authors write today and covers what five operators cannot (a join against a watchlist, a computed column). It exists only in a rule, in the block's language, and is held to two checks:

1. **It is a filter.** The engine parses it in place and checks that it only removes rows: KQL `where`, `filter`, `search` and `join kind=leftanti`; SPL `search`, `where` and `regex`; a boolean term for Lucene, Datadog, S1QL and Exabeam; a boolean expression for YARA-L `events`. Anything else is `exclusion_not_a_filter`.
2. **It parses in place**, as 4.2's last paragraph says.

`let` (KQL, with `raw` only) is kept with stricter rules: a name two applicable exclusions bind to different values, or that the base query declares, is `exclusion_let`; so is a value that is not a string, number or boolean.

#### 4.4 Native objects

Native mode writes one vendor object per (exclusion, rule, tenant), owned by opentide:

- Its id or name is `opentide-<name>` (Falco: `opentide_<name>`). Deploy creates, updates and deletes owned objects only. An object an analyst added in the console is never read, changed or removed.
- An exclusion removed from the repository, disabled, or expired is deleted from the vendor on the rule's next deploy. `DISABLEMENT` of the rule leaves the objects in place; `DELETION` deletes them first.
- The object carries `reason` as its description, and `expires` as the vendor's own expiry where the vendor has one, so that the vendor stops applying it on time even if no deploy runs.

| Platform | Object | Key fields | Vendor expiry |
|----------|--------|------------|---------------|
| `elastic` | exception list item in the rule's `rule_default` list (created with the rule if absent), `item_id: opentide-<name>` | one `match` / `match_any` / `wildcard` entry per condition, `operator: included`; `comments: [reason]` | `expire_time`: the end of `expires`, UTC |
| `sysdig` | Falco exception on the deployed rule, `name: opentide_<name>` | `fields`, `comps`, `values` (tuple form, one row) | none: the hygiene job's redeploy removes it |

Elastic `exceptions` and Sysdig `exceptions` keep their meaning: lists or exceptions the author manages directly, with no tenant and no expiry. They are not exclusions in the sense of this RFC.

### 5. Where exclusions live

#### 5.1 In the rule

`configurations.<platform>.exclusions` is a shared key of every block: a list of entries. `match` is a list of conditions, in the block's language. `tenants` (a list of tenant names) narrows the entry; without it, it applies to every tenant the block reaches.

This is the place for **detection knowledge** (an exclusion with no `tenants`, no expiry required, shared with the rule) and for a tenant exclusion that only this rule needs and the rule's owners accept to carry.

#### 5.2 In `exclusions.toml`

`.opentide/configurations/exclusions.toml` holds `[[exclusions]]` entries. It is configuration, not an object: it is merged across the [configuration layers](../specs/configuration.md#merge-layers) entry by entry on `name`, exactly as `backtest.toml` merges `[[exceptions]]` (a later layer's entry of the same name replaces it whole, in place), so an MSSP's parent instance and a customer's workspace each contribute their own. In CI it is read from the trusted configuration, as `backtest.toml` is.

This is the place for **tenant knowledge**: the file can have its own reviewers, it is never exported, and one entry reaches every rule it targets.

`match` is a table keyed by platform id, each value a list of conditions in that platform's language, because field names are not portable. **The platforms an entry applies to are exactly the keys of its `match`**: there is no separate platform selector to disagree with them.

`conditions` targets rules with the guard of [modifiers](../specs/modifiers.md#guard-conditions):

| Condition | Type | Holds when |
|-----------|------|------------|
| `rules` | non-empty list of rule UUIDs | the rule's `metadata.uuid` is listed |
| `flags` | non-empty list[string] | the block's `flags` share at least one item with the list |
| `tenants` | non-empty list[string] | the tenant is listed; each name MUST be configured for at least one platform of `match` |
| `status` | non-empty list[string] | the block's status is listed; each MUST be a status `deployment.toml` defines |

An entry applies when every condition it gives holds, and a condition holds when any of its values does. `rules` or `flags` is required (`exclusion_targets`): an exclusion for every rule of a platform would compile a field into queries that may not have it, which KQL refuses at deploy and the other languages silently ignore. A tenant-wide vendor setting is not an exclusion. An entry that targets no rule is `exclusion_unused` (warning).

`flags` is the intended handle: a rule author marks the rules that share a shape (`network-scan`, `process-creation`, `admin-tools`), and a tenant's exclusions target the flag. A modifier cannot edit `flags`, so the targeting is decided by the rule, not by another configuration file.

The file also carries the hygiene settings:

```toml
[settings]
max_lifetime = "365d"   # the longest expiry allowed when an entry is added or changed
warn_before  = "14d"    # the hygiene job lists an entry from this many days before it expires
```

#### 5.3 Composition

For one (rule, platform, tenant), the applicable exclusions are the rule's, then the file's, each in `name` order. A name used by both for one rule and platform is `exclusion_duplicate`. The order changes nothing in meaning ([3](#meaning)); it fixes the compiled text, so that goldens and diffs are stable.

An exclusion applies only where the rule deploys: it never widens a block's own `tenants`. A tenant name in a rule exclusion MUST be configured for the block's platform; an unknown name is `exclusion_unknown_tenant`, naming the configured tenants. Today's silent no-op on a typo is the bug this closes.

A dry run with no tenant compiles for the [preview tenant](../specs/deployment.md): tenant-scoped exclusions do not apply, the others do.

### 6. Sharing and docs

- [Sharing](../specs/sharing.md) MUST strip from a shared rule every rule exclusion that sets `tenants`. Rule exclusions without `tenants` are detection logic and are shared. `exclusions.toml` is configuration, which sharing never exports.
- Generated rule docs list rule exclusions without `tenants` in full, and for tenant-scoped and workspace exclusions only their count per tenant.

### 7. Expiry

The date has to mean something on the tenant, not only in the repository. An inline exclusion is text inside the deployed query: it keeps hiding matches until the rule is deployed again, whatever its `expires` says. So expiry has three parts, each with one owner.

#### 7.1 Dates

- `expires` is the last day the exclusion applies, inclusive, in UTC.
- **Deploy is the only place the date decides anything.** An exclusion is applied by a deploy run on date `d` when `d <= expires`. The run's date is read once, at its start, and is the same for every rule and tenant of the run. A dry run uses the same date, so the plan shows what the deploy will do.
- `validate` checks the date against the calendar only to help: `exclusion_expiring` (warning) inside `warn_before`, `exclusion_expired` (warning) after it. Neither fails a pull request. A pull request that touches nothing related never turns red because a day passed; the hygiene job ([7.3](#73-the-exclusions-hygiene-job)) owns what the calendar does.
- `max_lifetime` bounds a new or changed `expires`: `validate` compares it with the date of the pull request's head commit, so the check is reproducible for a given commit, and an entry over the horizon is `exclusion_lifetime` (error). An entry not changed since an earlier commit is not re-checked: a policy tightened later does not fail old entries, the hygiene job lists them.
- Renewing is editing `expires` (and, by convention, `ticket`) in a pull request. Removing is deleting the entry.

#### 7.2 Deployment state records what was applied

Deploy records, in each rule's deployment-state shard, per platform and tenant, the exclusions it applied:

```json
"exclusions": [
  {"name": "build-agents-encoded-ps", "source": "rule", "expires": "2027-06-30", "digest": "sha256:…"},
  {"name": "fabrikam-qualys-scanner", "source": "workspace", "expires": "2027-03-31", "digest": "sha256:…"}
]
```

`digest` is the hash of the compiled conditions, so a changed entry is a different record. The list is absent when none applied, sorted by `name`, and written by the same [write-back](../specs/deployment-state.md#continuous-integration) as the rest of the shard. With this record, whether a tenant still runs an expired exclusion is a question the repository answers, without reading the tenant and without the vendor's credentials.

#### 7.3 The exclusions hygiene job

`opentide setup ci --exclusions` adds a scheduled job, `opentide-exclusions`, beside the [drift job](../specs/workspace.md#drift-job). Default schedule `30 0 * * *` UTC, so an exclusion stops within an hour of its last day ending. It runs on the default branch only, never on a push or a pull request, and runs:

```text
opentide --json exclusions hygiene --format markdown --output opentide-reports/exclusions.md
```

which does four things, in this order:

1. **Re-arm.** From deployment state, find every (rule, platform, tenant) that carries an exclusion whose `expires` is before today, or whose `digest` no longer matches an applicable entry. Deploy those rules, narrowed to those tenants, from the default branch's tip, in the `RELEASE` strategy, with the production environment's credentials and lock (the same `resource_group`, Exclusive Lock or wait as the drift job). This is the deploy the next merge would have done: it sends what the repository says on this date, nothing more, so it needs no review of its own. A narrowed deploy applies every deploy rule (preflight, the write check, `max_changed_rules`) and never deletes a rule. Its state is written back as any production deploy's is. With `--no-exclusions-rearm` the job only reports.
2. **Warn.** Open or update one issue labelled `opentide-exclusions` listing, grouped by `owner`, every entry inside `warn_before` (with its rules and tenants and days left), every entry over today's `max_lifetime` horizon, and every entry the re-arm could not remove (with the deploy error). Comment on each run while the list changes; close the issue when it is empty.
3. **Clean up.** Open or update one pull request on the branch `opentide/exclusions-expired`, labelled `opentide-exclusions`, that deletes every expired entry from `exclusions.toml` and from the rules. The tenant no longer applies them (step 1); the pull request keeps the repository honest about it. A person merges it, or renews an entry instead. The job MUST NOT commit to the default branch.
4. **Report.** Exit 0 when nothing expired is still deployed. Exit 1 when a re-arm failed, with the Markdown report written. Exit 2 for a usage or configuration error, with no report.

Native exclusions with a vendor expiry (Elastic `expire_time`) stop on the vendor's side at the same moment, so the re-arm only deletes an object the vendor already ignores. Falco exceptions and every inline exclusion rely on the re-arm.

The guarantee: an expired exclusion stops applying within one scheduled run of its last day, or the job fails and the issue says which rule, tenant and error. The [drift job](../specs/workspace.md#drift-job) is the second net: it compiles the tip on its own date, so an expired exclusion still on a tenant shows as drift, with the cause `exclusion_expired` on the finding.

| `setup ci` option | Default | Effect |
|-------------------|---------|--------|
| `--exclusions` / `--no-exclusions` | off | Adds or removes the job. |
| `--exclusions-schedule` | `30 0 * * *` | The cron. |
| `--exclusions-rearm` / `--no-exclusions-rearm` | on | Off: report only, no deploy. |
| `--exclusions-pr` / `--no-exclusions-pr` | on | Off: no clean-up pull request. |
| `--exclusions-issue` / `--no-exclusions-issue` | on | Off: the job only fails and keeps its report. |

Per provider, the job follows the drift job's file, permissions and lock, with `contents: write`, `pull-requests: write` and `issues: write` on GitHub, and with the production deploy job's environment (not `action: access`) on GitLab, because it deploys.

### 8. Commands, plan and `--json`

- **Plan and dry run.** Each (rule, tenant) row gains `exclusions: [{name, source: rule|workspace, mode, status: applied|expired|disabled, expires, reason}]`. A dry run shows the compiled query for each tenant whose query differs from the base, and for native mode the object it would write.
- **`opentide exclusions list`** prints every entry with its source, tenants, owner, expiry, the rules it targets, and whether deployment state says it is applied. `--expiring 30d`, `--expired`, `--tenant`, `--rule`, `--owner`; `--json`.
- **`opentide exclusions explain <rule> --tenant t`** prints the base query, each applicable exclusion, and the compiled result.
- **`opentide exclusions hygiene`** is the job's command ([7.3](#73-the-exclusions-hygiene-job)); without `--rearm` it only reports, which is also how a person runs it locally.
- **Backtest** ([RFC 0023](0023-backtesting-and-alert-budgets.md)) runs per tenant with exclusions compiled in and reports per exclusion the alerts it removed over the window. One that removed nothing is listed by the hygiene issue as a candidate for removal.
- **MCP** `list_exclusions` and `explain_exclusions`; the authoring skill proposes an exclusion instead of editing the base query.

### 9. The language server

The editor checks what deploy will send, not only what the author wrote. The language server precomputes every query a rule will be deployed as, exclusions compiled in, and validates that final text, so an exclusion that breaks a query, names a missing field or cannot compile on a platform is red in the editor before a pull request exists.

- **One compiler, one configuration.** The server compiles exclusions with the `opentide-compile` function that deploy and `validate` call ([Compatibility](#11-compatibility-and-upgrade-path)), over the same merged configuration: `exclusions.toml` across its layers and the platform files' tenants, open buffers first. It MUST NOT have a compiler of its own.
- **Variants, not tenants.** For each enabled block, the server groups the block's tenants by their set of applicable exclusions and compiles one **variant** per distinct set. Tenants with the same set share one compile, so a block has at most one variant per tenant plus the one for tenants no tenant-scoped exclusion reaches. Each variant passes the platform's offline language check, exactly as the base query does.
- **Findings land on the exclusion.** A fault in the base query is reported where it is today. A fault that appears only in a variant is `exclusion_query`, reported on the exclusion that introduces it, naming the tenants of the variant: in a rule, on the entry's `match` or `raw`; for a workspace exclusion, on the block's `query`, with related information pointing to the entry in `exclusions.toml`. When several exclusions are in the variant, the server bisects them to name the one at fault. `exclusion_field_unknown` and `exclusion_operator_unsupported` are reported on the condition.
- **The file is checked against what it reaches.** In `exclusions.toml`, the server reports the entry codes ([Diagnostics](#10-diagnostics)) on each entry, then compiles the variants of every rule the entry targets and reports each failure on the entry, with related information linking the failing rule and tenant. It shows, as a hint on the entry, how many rules and tenants it reaches; `exclusion_unused` when none. Past 200 targeted rules, it checks in the background and publishes results as they come; typing is never blocked.
- **Invalidation.** A change to `exclusions.toml`, to a platform file's tenants, or to a rule's `flags`, `status`, `tenants` or uuid changes what is targeted: the server re-checks the open rule files and the open `exclusions.toml`, and the rest of the workspace on the next workspace check.
- **Dates.** The server decides applicability as deploy does, on the machine's current UTC date. An expired exclusion is left out of every variant, and its entry is reported `exclusion_expired` with the unnecessary tag, so editors grey it out.
- **Native platforms.** For Elastic and Sysdig there is no query to recompile: the server builds the exception items or Falco exceptions deploy would write and checks them against the vendor's shape (Elastic entry types per condition, Falco fields from its field catalogue).
- **Seeing the final text.** A code lens on each block's query reads, for example, `3 exclusions · 2 variants`. The request `opentide/compiledExclusions` (`{ uri, platform, tenant? }` → `{ variants: [{ tenants, exclusions: [{ name, source, status, expires }], compiled }] }`, where `compiled` is the query, or the native objects as JSON) lets an editor open each variant as a read-only document. `opentide/compiledKql` and `opentide/compiledSpl` take an optional `tenant` and include that tenant's exclusions.
- **Parity.** For any workspace, the server and `opentide validate` report the same `exclusion_*` codes on the same entries; the language server's parity test runs over the exclusion fixtures.

### 10. Diagnostics

| Code | Level | Trigger | Example |
|------|-------|---------|---------|
| `exclusion_invalid` | error | a missing or unknown key; a bad `name`; a condition with no operator or two; an empty list; `raw` or `let` outside a rule; `match` and `raw` both or neither | `{name: x, reason: y}` |
| `exclusion_duplicate` | error | a name repeated in a home, or used by both homes for one rule and platform | two `name: scanner` |
| `exclusion_targets` | error | a workspace entry with neither `rules` nor `flags` | `conditions = {tenants = ["a"]}` |
| `exclusion_unknown_tenant` | error | a tenant not configured for the platform | `tenants: [fabrikma]` |
| `exclusion_unsupported` | error | an applicable exclusion on an `unsupported` platform | any exclusion on `bitdefender` |
| `exclusion_operator_unsupported` | error | an operator the platform cannot compile without case, or not at all | `cidr` on `carbon_black_cloud` |
| `exclusion_field` | error | a YARA-L field without an event variable of `events` | `field: principal.hostname` |
| `exclusion_not_a_filter` | error | a `raw` part that does more than remove rows | `raw: '\| summarize count()'` |
| `exclusion_let` | error | a `let` bound twice differently, declared by the base query, or not a scalar | `let: {x: [1]}` |
| `exclusion_query` | error | the query compiled for a tenant fails the language check | `raw: '\| where ('` |
| `exclusion_missing_expiry` | error | no `expires` on an entry that needs one | a tenant-scoped rule exclusion without it |
| `exclusion_lifetime` | error | a new or changed `expires` beyond `max_lifetime` | `expires: 2030-01-01` |
| `exclusion_field_unknown` | warning | a field the platform's field catalogue, or the rule's log source `columns` ([RFC 0013](0013-visibility-logsource-is-a-dataset.md)), does not have | `field: DevcieName` |
| `exclusion_unused` | warning | a workspace entry that targets no rule | `flags = ["no-such-flag"]` |
| `exclusion_expiring` | warning | `expires` within `warn_before` | — |
| `exclusion_expired` | warning | `expires` is past (deploy no longer applies it) | — |

Each code gets a page under `diagnostics/`, as the other codes do.

### 11. Compatibility and upgrade path

| Today | After | Action |
|-------|-------|--------|
| Sentinel / Defender `exclusions[]` with `query`, `reason`, `tenant`, `let` | read as `raw`, `tenants: [tenant]`, `let` | `opentide migrate` rewrites the keys and adds `name` (`legacy-<index>`). Compiles to the same text, byte for byte, except the escaping fix of [Problem 8](#problems). |
| a tenant-scoped legacy exclusion without owner or expiry | `exclusion_invalid` (owner), `exclusion_missing_expiry` | `opentide migrate --exclusions-owner <team> --exclusions-expire-in <days>` fills both explicitly; migrate never invents them. This is the breaking change: tenant tuning must now have an owner and an end. |
| a legacy exclusion with no tenant | needs `owner` only | migrate fills `owner` from `--exclusions-owner`. |
| a misspelled `tenant` | `exclusion_unknown_tenant` | Fix the name. |
| a `let` value that is a list or map | `exclusion_let` | Make it a string, or move it to `match`. |
| a raw fragment that is not a filter | `exclusion_not_a_filter` | Move the logic into `query`: it was never an exclusion. |
| Elastic and Sysdig `exceptions` | unchanged | — |

The two KQL compilers become one: `opentide-compile` keeps the compiler, the analysis calls it, and `opentide-kql::compile_kql_query` is removed.

Rollout, each step shippable alone:

1. The entry (`name`, `owner`, `expires`, `tenants`), `raw` on Sentinel and Defender, the date rule at deploy, the state record, and the codes.
2. `match` on Sentinel and Defender (KQL).
3. `exclusions.toml`, its targeting and merge, `opentide exclusions list` and `explain`; the language server's variants, findings on the exclusion and `opentide/compiledExclusions` for Sentinel and Defender.
4. The hygiene job and `opentide exclusions hygiene`; drift's `exclusion_expired` cause.
5. Inline on SPL, Lucene (CBC, Graylog), ES\|QL, Datadog, YARA-L, Exabeam, CQL, S1QL, each with its goldens and its language server variants, as its **(unverified)** rows are probed.
6. Native on Elastic and Sysdig.
7. Backtest per-exclusion counts, MCP tools, sharing and docs rules.

### 12. Test plan

- **Compiler goldens.** For every inline language: one golden per operator, the list form of `is` and `cidr`, a two-exclusion disjunction, an exclusion with three conditions, and an escaping case (quotes, backslashes, wildcards, newlines). Each compiled query also passes the language's offline check.
- **Equivalence.** For KQL, SPL and ES\|QL, a property test evaluates `base and not (E1 or … or En)` over generated rows in a reference evaluator, and the compiled query over the same rows through the analysis engine's evaluator where one exists, and compares.
- **Native.** Request goldens for the Elastic item and the Falco exception; a cassette test per platform for create, update, delete on removal, delete on expiry, untouched console-created objects, and `DELETION` of the rule.
- **Dates.** A clock-injected test: the last day applies, the next day does not; a dry run and a deploy of one run agree; `validate` with an expired entry exits 0 with `exclusion_expired`; `exclusion_lifetime` uses the head commit's date.
- **State and hygiene.** Fixtures of deployment state with applied exclusions; `exclusions hygiene` selects exactly the (rule, tenant) pairs with an expired or changed record, deploys them narrowed, writes the state back, and produces the issue and the clean-up diff; a re-arm failure exits 1 with the report.
- **Language server.** Over the exclusion fixtures: one variant per distinct set of applicable exclusions; a `raw` that breaks the query is reported on that entry with the variant's tenants; a workspace exclusion that breaks one targeted rule is reported on the entry with a related link to the rule; an edit to `exclusions.toml` re-checks an open rule; an expired entry drops out of the variant; the codes and ranges match `opentide validate`'s.
- **Merge.** `exclusions.toml` across the bundled, workspace and parent layers merges on `name` as `backtest.toml` does.
- **Compatibility.** Every existing Sentinel and Defender fixture compiles to the same text as today, except the `let`-escaping case, which gets its own regression test.
- **Diagnostics.** One invalid fixture per code under `fixtures/exclusions/invalid/`, checked by `scripts/validate.py`.
- **Sharing.** A MISP export of a rule with a tenant-scoped rule exclusion and a targeting workspace exclusion contains neither.

## Drawbacks

- **The hygiene job deploys on a schedule.** It writes to production without a merge. It only ever sends what the default branch says on that date, holds the deploy lock, and can be set to report only; but a team that wants every production write to follow a merge has to choose between that and an expired exclusion staying live until the next merge.
- **Per-platform `match` in the file.** Field names are not portable, so an entry for three platforms states its condition three times. A portable form needs a field vocabulary this RFC does not define.
- **Five operators.** Some real exclusions need a regex or a lookup. They are written as `raw` in the rule, in one language, which is deliberate friction.
- **Mandatory expiry on tenant tuning.** Some exclusions are permanent for a tenant (a domain controller is always one). They are renewed once a year with a reason, or, when they hold for every tenant, written as detection knowledge in the rule.
- **More state.** Deployment state grows a list per rule and tenant.

## Alternatives

- **An exclusion object family (`exclusion::1.0` under `objects/exclusions/`)**: this RFC's first draft. Rejected: an exclusion is tenant tuning, which the workspace already keeps in configuration (`[[modifiers]]`, `backtest.toml`, `drift.toml`); a new object family brings a schema, an index entry, docs pages and sharing rules for something that is never shared and has no identity outside its tenants. It also needed its own selector language where the modifier guard already exists.
- **Naming the file `exceptions.toml`.** Rejected for `exclusions.toml`: "exception" already names three different things here (Elastic's block `exceptions`, Falco's block `exceptions`, and the budget `[[exceptions]]` of `backtest.toml`). The concept, the block key and the file share one word so that `exclusions` always means this contract.
- **Exclusions as modifiers** (a `[modifiers.exclude]` table in each platform file). Reuses the guard, but scatters one tenant's tuning across fourteen platform files, and gives modifiers, which edit fields, a second job that edits queries. The file reuses the guard without the scatter.
- **Expiry enforced by `validate`** (the first draft: `exclusion_expired` an error). Rejected: every pull request turns red on the morning an unrelated exclusion expires, and the tenant still runs the exclusion until someone redeploys. The failure lands on the wrong person and does not protect the tenant.
- **Expiry enforced only by vendor expiry fields.** Only Elastic (and Datadog's suppressions) have one; eleven platforms would never expire.
- **Expiry enforced by a clean-up pull request alone.** Keeps every production write behind a merge, but an unmerged pull request leaves the detection disarmed indefinitely: the failure mode is silent and fails open. The job opens the pull request too, after re-arming.
- **A portable predicate over a common field vocabulary (ECS or OCSF names).** One entry for every platform. Deferred: opentide has no field vocabulary per platform, and a wrong mapping silently excludes nothing. A natural follow-up once log source `columns` ([RFC 0013](0013-visibility-logsource-is-a-dataset.md)) carry a normalised name.
- **Native everywhere.** Most platforms have no per-rule exception object; tenant-wide suppressions (Defender alert tuning, Splunk notable suppressions, SentinelOne exclusions) act on all rules and are vendor settings, not rule content.
- **A mode chosen per tenant** (the first draft's `exclusions_mode`). Rejected for one mode per platform: two behaviours to test and explain, for no case anyone asked for.

## Unresolved questions

| Question | Position taken | Probe |
|----------|----------------|-------|
| Do Elastic ES\|QL rules accept exception lists? | inline for `esql` until confirmed | create an ES\|QL rule with a `rule_default` list on Kibana 8.x and 9.x and check the alerts |
| Does LogScale CQL accept `!( … or … )` around a compound filter? | unsupported until confirmed | run the compiled filter in a Next-Gen SIEM correlation rule preview |
| Which S1QL operators exist for `starts with` and `ends with` in STAR rules? | unsupported until confirmed | compile each against Deep Visibility on a test console |
| Does Exabeam's query language have a CIDR test? | unsupported until confirmed | compile `cidr` against a test tenant |
| Can a HarfangLab whitelist be scoped to one Sigma rule through the API? | `unsupported` | read the `WhitelistRule` API schema on a test instance |
| Can a GravityZone exclusion rule be limited to one custom detection rule? | `unsupported` | create an exclusion rule with a `detection` filter and test |
| Should the hygiene job's re-arm also run in `PREVIEW` scope? | no: staging is redeployed by every pull request | review with users of long-lived staging tenants |
| Should `exclusion_field_unknown` be an error where the field catalogue is complete (Falco)? | warning everywhere at first | count false positives on the corpus |

## Revision notes

What changed from the 2026-12-04 draft, and why:

| First draft | This revision | Why |
|-------------|---------------|-----|
| `exclusion::1.0` objects under `objects/exclusions/` | `.opentide/configurations/exclusions.toml` | Tenant tuning is configuration in this workspace; no new object family |
| selectors `uuids`, `objectives`, `tags`, `platforms` | `conditions`: `rules`, `flags`, `tenants`, `status` (the modifier guard); platforms = keys of `match` | One guard language across the workspace; one less thing to disagree |
| nine operators, `case`, `in_list`, `matches`, `exists` | five operators, always case-insensitive | Each removed one has a dialect per vendor; `raw` covers the rest |
| `id` | `name` | The key every TOML entry in the workspace uses |
| `owner` and `expires` by policy table | required, except expiry on untenanted rule exclusions | One contract, no knob |
| `exclusion_expired` an error in `validate` | a warning; deploy applies by date; the hygiene job re-arms | Calendar failures landed on unrelated pull requests and never reached the tenant |
| `opentide exclusions expire` for a job someone writes | `opentide exclusions hygiene` and the generated job; applied exclusions in deployment state | Expiry tracked from what was deployed, not guessed |
| Datadog inline or native per tenant | Datadog inline | One mode per platform |
| 23 codes | 16 | Shape faults are one code |
| the editor checked the rule as written | the language server compiles and checks each variant, findings on the exclusion (2026-12-20) | An exclusion that breaks a query must be red before a pull request |

## References

- [specs/platforms/sentinel-1.0.md](../specs/platforms/sentinel-1.0.md#exclusions-sentinelexclusion), [microsoft-defender-1.0.md](../specs/platforms/microsoft-defender-1.0.md#exclusions-defenderexclusion) — today's exclusions
- [specs/platforms/elastic-1.0.md](../specs/platforms/elastic-1.0.md#exceptions-elasticexceptions), [sysdig-1.1.md](../specs/platforms/sysdig-1.1.md#exceptions-sysdigexception), [bitdefender-1.0.md](../specs/platforms/bitdefender-1.0.md) — vendor-native exceptions
- [specs/modifiers.md](../specs/modifiers.md#guard-conditions) — the `conditions` guard
- [specs/backtest.md](../specs/backtest.md#the-budget-file) — `backtest.toml`, its merge on `name` and its expiring exceptions
- [specs/workspace.md](../specs/workspace.md#drift-job) — the drift job the hygiene job sits beside
- opentidehq/opentide `crates/opentide-compile/src/kql.rs` (`compile_query`), `crates/opentide-kql/src/lib.rs` (`compile_kql_query`) — the two KQL compilers
- Elastic, "Rule exceptions" and the Exception lists API (`expire_time`, `rule_default`)
- Falco, "Rule exceptions" (`fields`, `comps`, `values`)
- Google, YARA-L 2.0 functions (`net.ip_in_range_cidr`, `strings.contains`)
