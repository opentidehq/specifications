# RFC 0033: Splunk search macros, maintained in the repository, deployed, and used to validate rules

- **RFC:** 0033
- **Title:** Splunk search macros: maintained, deployed, and used to validate rules
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-17
- **Accepted:** 2026-12-18. The normative text is [specs/platforms/splunk-macros-1.0.md](../specs/platforms/splunk-macros-1.0.md) 1.0 and the amendments listed in [§1](#1-affected-specs). Implemented in opentide, see Implementation. No Splunk tenant was available when the RFC was written; its test plan's probes P1 to P7 were run afterwards on Splunk 9.4.18 and 10.6.1.1 and held, with two corrections now in the spec (the token needs `admin_all_objects`; a create leaves the token's user as the owner). P8, with Enterprise Security, was not run. The text below is kept as written.
- **Spec:** [specs/platforms/splunk-macros-1.0.md](../specs/platforms/splunk-macros-1.0.md) 1.0; amendments to [splunk-1.0](../specs/platforms/splunk-1.0.md) 1.5, [drift](../specs/drift.md) 1.15, [deployment-state](../specs/deployment-state.md) 1.19, [deployment](../specs/deployment.md) 1.11, [workspace](../specs/workspace.md) 1.16, [validation](../specs/validation.md) 1.31, [configuration](../specs/configuration.md) 1.6 ([§1](#1-affected-specs))
- **Issue:** [opentidehq/opentide#3554](https://github.com/opentidehq/opentide/issues/3554) (macros in TOML, deploy, validation) and [opentidehq/opentide#3555](https://github.com/opentidehq/opentide/issues/3555) (drift over platform-level objects: the Splunk macro kind)
- **Implementation:** done in opentidehq/opentide, all merged 2026-12-18: [#3993](https://github.com/opentidehq/opentide/pull/3993) (A: the configuration model, its checks, resolution, expansion, diagnostics and the language server, offline), [#3996](https://github.com/opentidehq/opentide/pull/3996) (B: the connector, the state file, deploy ordering and `opentide sync splunk`), [#3997](https://github.com/opentidehq/opentide/pull/3997) (C: the drift kind `splunk_search_macro`); fixes [#4027](https://github.com/opentidehq/opentide/pull/4027), [#4029](https://github.com/opentidehq/opentide/pull/4029), [#4033](https://github.com/opentidehq/opentide/pull/4033) and [#4034](https://github.com/opentidehq/opentide/pull/4034). The issues [#3554](https://github.com/opentidehq/opentide/issues/3554) and [#3555](https://github.com/opentidehq/opentide/issues/3555) are closed.
- **Related:** [RFC 0029](0029-falco-definitions.md) and [sysdig-falco-1.0](../specs/platforms/sysdig-falco-1.0.md) (the same model for Sysdig's Falco macros and lists, which this mirrors), [RFC 0024](0024-drift-detection.md) (drift's object kinds; its 12.2 row for Splunk macros is replaced by [§14](#14-drift)), [RFC 0030](0030-splunk-2.0-saved-searches.md) (Splunk 2.0, draft, independent of this), [RFC 0013](0013-visibility-logsource-is-a-dataset.md) (which removed the `macros` dataset key)

This is a platform RFC: it adds deploy calls, a lifecycle, a state file and a snapshot to the Splunk platform. Its "block" is the `[[macros]]` array of `platforms/splunk.toml`; the rule block that calls a macro is shown beside it. **No Splunk tenant was available**: every wire behaviour below is from Splunk's documentation and SDK, marked *documented, not probed*, and the probes to run are listed in the [test plan](#test-plan).

## Summary

- **Platform and contract.** `splunk` (Splunk), unchanged block `platform::splunk::1.0`. The macros are configuration with the contract `splunk.macros::1.0`, top-level `[[macros]]` tables of `.opentide/configurations/platforms/splunk.toml`, beside `[[tenants]]`. Each entry names its tenants.
- **API surface.** Splunk's management API, `configs/conf-macros` in the namespace `servicesNS/nobody/<app>`, and the entry's `/acl` for its sharing. Not `admin/macros` or `data/macros` (Splunk Web's handlers, undocumented in the REST reference), not `properties/macros` (which community reports show half-creating a stanza).
- **Identity.** A macro on a tenant is (name, arity, app): Splunk's stanza `name(n)` in one app. No vendor id exists; a per-tenant state file `.opentide/states/splunk-macros/<tenant>.json` records which identities opentide deployed, so it never writes or deletes a macro it did not create or that a person did not hand to it.
- **Validation.** A rule's backtick calls resolve per tenant: the file, then the tenant's snapshot (`opentide sync splunk`), then, only without a snapshot, the bundled ES/ESCU catalogue. The argument count is checked, each definition is parsed, and the rule's search is parsed again with its macros expanded, reporting an error inside a macro at the call that brought it in.
- **Deploy.** Macros before saved searches; read before write and read back after; a macro that leaves the file is retirable and deleted only with `deploy --retire-definitions`, when nothing calls it.
- **Drift.** A new kind, `splunk_search_macro`, compared by deploy's own unchanged check, fixable both ways.
- **Additive.** Nothing changes for a workspace without `[[macros]]`.

## Motivation

Someone edits a search macro in Splunk Web, the macro breaks, and every saved search that calls it breaks silently: it still runs, it just stops matching (opentide#3554). opentide cannot see it:

| Today | With `[[macros]]` |
|-------|-------------------|
| A backtick call is opaque: the engine and the language server never expand it; `data/catalogs/spl/macros.toml` only documents a few ES/ESCU names | Every call resolves per tenant and is expanded; a broken definition is an error on the entry, and a definition that breaks where it is called is an error on the rule, at the call |
| Whether a macro exists on a tenant, its arguments, its definition: unknown | The file, then the tenant's snapshot, say it; an unknown macro is an error once the tenant has a snapshot |
| A macro shared by many rules is edited in Splunk Web, with no review | It is an entry of `splunk.toml`, reviewed in git, deployed by opentide; a console edit is warned about and overwritten, and drift reports it between deploys |
| A rule and the macro it needs ship separately, in any order | The macro deploys before the saved searches that call it, in the same run |

### Why this is not the removed `macros` key

opentide 0.20.0 accepted `macros` on a dataset of `visibility.toml`; 0.20.1 removed it with "Splunk macros are not declared" ([RFC 0013](0013-visibility-logsource-is-a-dataset.md), [visibility](../specs/visibility.md); the message is opentide's `LEGACY_DATASET_KEYS` in `crates/opentide-schema/src/configuration/models.rs`). That key listed macro names as declared data, for a visibility check. Nothing deployed it, nothing read a definition, and a name in it proved nothing about a tenant. It stays removed. The entries of this RFC are a different thing: the macro itself (definition, arguments, app, sharing), owned by the repository and deployed, so its definition is known and can be checked. The issue placed the old key in the platform configuration; it was a `visibility.toml` dataset key.

### Choices and their reasons

- **The platform file, not `splunk-macros.toml`.** Sysdig's Falco definitions shipped in a separate `platforms/sysdig-falco.toml` (opentide 1.3.0) and moved into `platforms/sysdig.toml` in 1.3.1 ([sysdig-falco-1.0](../specs/platforms/sysdig-falco-1.0.md) rev. 3, opentidehq/opentide#3560): an entry names tenants that live in the platform file, and one file keeps them together. The issue left the name to the spec; the platform file it is.
- **Not a shared shape across platforms.** Falco's entries append and carry items; Splunk's carry arguments, apps and sharing. A third platform (KQL functions, Elastic) can decide a shared shape then.
- **Identity (name, arity, app).** Splunk's own: `[foo]`, `[foo(1)]` and `[foo(2)]` are three macros (`macros.conf.spec`), and a stanza lives in one app's `macros.conf`.
- **`configs/conf-macros`.** Documented in the REST reference and used by Splunk's Python SDK (`PATH_MACROS = "configs/conf-macros/"`); RFC 0024's placeholder row already named it.
- **The drift kind `splunk_search_macro`.** Kinds carry their platform (`sysdig_falco_definition`, `sysdig_policy_name`), and RFC 0024 §12.2 reserved this name. A bare `macro` would collide with the `kind: macro` inside a Sysdig Falco key.

## Research

### Sources

| Label | Source | Date |
|-------|--------|------|
| `[conf]` | Splunk Enterprise Admin Manual 10.6, `macros.conf` reference (help.splunk.com, 10.6.0 configuration file reference): stanza naming with `(<numargs>)`, `args`, `definition`, `validation`, `errormsg`, `iseval`, `description` | read 2026-12-17 |
| `[rest]` | Splunk REST API Reference, configuration endpoints `configs/conf-{file}` (create with `name`, update by `POST` to the stanza, `DELETE`), the access-control endpoint `{entry}/acl` (`owner` and `sharing` required: `app`, `global`, `user`; `perms.read`, `perms.write`), and the collection filter `search` (docs.splunk.com, 9.x; the latest pages redirect to help.splunk.com) | as cited, 2026-12-17 |
| `[sdk]` | Splunk's Python SDK, `splunk/splunk-sdk-python` `master`, `splunklib/client.py`: `PATH_MACROS = "configs/conf-macros/"`, `Macros.create(name, definition, **kwargs)` and `Macro.update` (`disabled`, `iseval`, `validation`, `errormsg`; an update always sends `definition`) | read 2026-12-17 |
| `[answers]` | Splunk Answers, "Not able to create Macro with Rest API" and "How to create new MACRO using Rest api": `properties/macros` reports success without a usable stanza; a `DELETE` there only disabled a macro for one user | read 2026-12-17 |
| `[opentide]` | opentidehq/opentide at `c887ea66b59a6f1665474235346f3d1a4623ce32`: `SplunkSetup.app` (the app saved searches go to), the removed dataset key `macros`, `data/catalogs/spl/macros.toml` | 2026-12-17 |
| `[prior]` | [RFC 0029](0029-falco-definitions.md) and its live findings F10 to F16 on Sysdig, the model this mirrors | 2026-12-11 |

No `[live]` row: no Splunk tenant was available to this work. Each row of the findings below is labelled with its source, and each wire behaviour the deploy depends on is an [unresolved question](#unresolved-questions) with the position the spec takes and a probe in the [test plan](#test-plan).

### Transport and authentication

| Item | Value | Source |
|------|-------|--------|
| Endpoint | the tenant's `url` and `port` (management port, 8089 by default), as for saved searches | `[opentide]` |
| Authentication | `Authorization: Bearer <token>`, the tenant's `setup.token`, as saved searches use | `[opentide]` |
| Namespace | `servicesNS/nobody/<app>`: owner `nobody` makes the stanza an app object, written to `etc/apps/<app>/local/macros.conf` | `[rest]` |
| Permissions | the capability `admin_all_objects` (the `admin` role, or a role granted it): every macro write under `servicesNS/nobody` (create, update, `/acl`, delete) answers `403` without it, although the same token writes saved searches there | `[rest]`, probed 2026-12-17 on Splunk 9.4.18 and 10.6.1.1 (P7) |
| Error shape | `{"messages": [{"type": "ERROR", "text": ...}]}`, HTTP 400, 404 (`Could not find object id=<stanza>`), 409 (exists) | `[rest]`, documented, not probed |
| Rate limits | none documented for the management API | `[rest]` |

### Findings

| # | Finding | Source |
|---|---------|--------|
| D1 | A stanza is `name` for a macro with no argument and `name(n)` with `n`; `[foobar]`, `[foobar(1)]` and `[foobar(2)]` are different macros | `[conf]` |
| D2 | `args` is a comma-separated list; names hold only alphanumerics, `_` and `-`, and may not repeat; ignored for a macro with no argument | `[conf]` |
| D3 | In `definition`, every `$arg$` is replaced by the argument, even inside quotation marks | `[conf]` |
| D4 | `iseval = true`: the definition is an eval expression returning a string, which is the expansion | `[conf]` |
| D5 | `validation` is an eval expression returning a boolean (true passes; false or null fails and shows `errormsg`) or a string (null passes; any string is the error) | `[conf]` |
| D6 | Macros are called with backticks and are not expanded inside quoted values | `[conf]` |
| D7 | `configs/conf-macros` creates a stanza from `name` and its keys, updates it by `POST` to the stanza, deletes it by `DELETE`; the SDK always sends `definition` on update | `[rest]`, `[sdk]` |
| D8 | Every entry has an `/acl` sub-endpoint; a `POST` there takes `owner` and `sharing` (`app`, `global`, `user`) and optionally `perms.read` and `perms.write` | `[rest]`, `[answers]` |
| D9 | `properties/macros` (the older generic endpoint) can report a create that never becomes a usable stanza, and its `DELETE` disabled a macro for one user only | `[answers]` |
| D10 | A read in an app namespace returns objects visible there: the app's own and global ones of other apps, each with `acl.app` | `[rest]` |
| D11 | A collection `GET` takes `search=<text>` to filter entries whose fields contain the text, and `count=0` for all | `[rest]` |

### What the docs leave open

Whether a create beside a global stanza of another app answers `409` (D10); whether an `/acl` `POST` without `perms` resets them; how `iseval` is stored (`1` or `true`); whether arguments are trimmed; whether `updated` changes on an ACL change; what a saved search does when a macro it calls is deleted. Each is a [question](#unresolved-questions).

## Detailed design

The normative text is [specs/platforms/splunk-macros-1.0.md](../specs/platforms/splunk-macros-1.0.md); where they differ, the spec wins.

### 1. Affected specs

| Spec | Version | Change |
|------|---------|--------|
| [specs/platforms/splunk-macros-1.0.md](../specs/platforms/splunk-macros-1.0.md) | new, 1.0 | The entries, their constraints, resolution, expansion, deploy, state, snapshot, drift kind and codes |
| [specs/platforms/splunk-1.0.md](../specs/platforms/splunk-1.0.md) | 1.4 to 1.5 | A pointer section: `platforms/splunk.toml` holds `[[macros]]`; macros deploy before saved searches; calls are resolved and expanded. Block schema unchanged |
| [specs/drift.md](../specs/drift.md) | 1.14 to 1.15 | The kind `splunk_search_macro`: scope, `--kind`, the starting kinds, toward the tenant, the reverse mapping, the fixture layout |
| [specs/deployment-state.md](../specs/deployment-state.md) | 1.18 to 1.19 | The state file `.opentide/states/splunk-macros/<tenant>.json` (`splunk.macros.state::1.0`), its JSON Schema, drift reads it |
| [specs/deployment.md](../specs/deployment.md) | 1.10 to 1.11 | `--retire-definitions` covers Splunk macros; a narrowed deploy of one macro by its key |
| [specs/workspace.md](../specs/workspace.md) | 1.15 to 1.16 | `splunk.toml` holds `[[macros]]`; `.opentide/states/splunk-macros/`; `.opentide/catalogs/splunk/<tenant>/` |
| [specs/validation.md](../specs/validation.md) | 1.30 to 1.31 | The state files are read in `full` scope; the macro codes, configuration errors and rule diagnostics |
| [specs/configuration.md](../specs/configuration.md) | 1.5 to 1.6 | A platform file may hold configuration arrays beside its tenants: `[[macros]]` of `sysdig.toml` and `splunk.toml` |
| [RFC 0024](0024-drift-detection.md) | note | 12.2's `splunk_search_macro` row is replaced by drift 1.15 |
| `schemas/splunk.macros.state.1.0.schema.json` | new | The state file's checker |
| Vocabularies | none | — |

### 2. Complete block

Every key the spec defines, equal to [splunk-macros.toml](../fixtures/platforms/splunk-macros/valid/splunk-macros.toml) (a test). The first entry fills every key; the second is global and is called by the first; the third is an `iseval` macro:

```toml
[[macros]]
name = "corp_process_by_user"                  # the stanza is corp_process_by_user(2), from args
args = ["user", "process"]                     # Splunk args = "user,process"
definition = '`corp_windows_process` user="$user$" process_name="$process$"'   # Splunk definition, sent as written
iseval = false                                 # Splunk iseval = 0
validation = 'len("$process$") > 0'            # Splunk validation, an eval expression
errormsg = "process must not be empty"         # Splunk errormsg, only with validation
description = "Process creations by one user on the corporate Windows hosts."  # Splunk description
app = "search"                                 # servicesNS/nobody/search; default: the tenant's setup.app
sharing = "app"                                # the ACL's sharing: app or global
tenants = ["splunk-prod"]                      # required; never sent
enabled = true                                 # false: absent; never sent

[[macros]]
name = "corp_windows_process"
definition = 'index=wineventlog sourcetype="XmlWinEventLog:Security" EventCode=4688'
description = "Windows process creation events. Owner: detection engineering."
sharing = "global"                             # visible to every app: on splunk-es, from SplunkEnterpriseSecuritySuite
tenants = ["splunk-prod", "splunk-es"]

[[macros]]
name = "corp_lookback"
args = ["days"]
definition = '"earliest=-" . "$days$" . "d"'
iseval = true
validation = "isint($days$) AND $days$ > 0"
errormsg = "days must be a positive integer"
tenants = ["splunk-prod"]
```

A rule's Splunk block that calls it (the `query` is not rewritten: the call is deployed as written, and resolves on the tenant):

```yaml
configurations:
  splunk:
    enabled: true
    status: PRODUCTION
    tenants: [splunk-prod]
    query: |
      `corp_process_by_user(alice, powershell.exe)`
      | stats count by host
```

opentide validates it on `splunk-prod` as `index=wineventlog sourcetype="XmlWinEventLog:Security" EventCode=4688 user="alice" process_name="powershell.exe" | stats count by host`.

### 3. Minimal block

[splunk-macros-minimal.toml](../fixtures/platforms/splunk-macros/valid/splunk-macros-minimal.toml): a macro with no argument, in the tenant's app, app-shared. Deploy sends `name`, `definition` and `iseval=0`, and no sharing call (a stanza created as `nobody` is app-shared):

```toml
[[macros]]
name = "corp_windows_auth"
definition = "index=wineventlog EventCode IN (4624, 4625)"
tenants = ["splunk-prod"]
```

And the smallest rule block that calls it:

```yaml
configurations:
  splunk:
    status: PRODUCTION
    query: "`corp_windows_auth` | stats count by user"
```

### 4. Block fields

| Key | Type | Required | Default | Allowed values | Splunk property | Notes |
|-----|------|----------|---------|----------------|-----------------|-------|
| `[[macros]]` | array of tables | no | none | — | `macros.conf` | Top level of `platforms/splunk.toml` |
| `name` | string | yes | — | `^[A-Za-z0-9_-]+$` | the stanza name, `name` or `name(n)` | Without the argument count (`splunk_macro_name`) |
| `args` | array of strings | no | `[]` | each `^[A-Za-z0-9_-]+$`, distinct | `args`, joined with `,` | The count is the arity; part of the identity |
| `definition` | string | yes | — | non-blank | `definition` | `$arg$` placeholders; an eval expression with `iseval` |
| `iseval` | boolean | no | `false` | — | `iseval` (`1`/`0`) | |
| `validation` | string | no | `""` | an eval expression | `validation` | Checked as eval offline; evaluated by Splunk on each call |
| `errormsg` | string | no | `""` | only with `validation` | `errormsg` | |
| `description` | string | no | `""` | — | `description` | Sent (Falco's is not: Sysdig has no such property) |
| `app` | string | no | the tenant's `setup.app` | non-blank | the namespace | Part of the identity |
| `sharing` | string | no | `app` | `app`, `global` | ACL `sharing` | `private` refused (`splunk_macro_config`) |
| `tenants` | array of strings | yes | — | Splunk tenants of `splunk.toml`, non-empty | none | Where the entry is defined |
| `enabled` | boolean | no | `true` | — | none | `false` reads the entry as absent |

**Settled: identity, app and sharing** (the issue's third question). An entry lives in one app per tenant (its `app`, else each tenant's own app); owner `nobody`. A rule's saved search runs in the tenant's `setup.app`, so a call sees macros of that app and global macros of any app, the app's own first: Splunk's precedence. An app-shared macro of another app is invisible to the rule (`splunk_macro_not_visible`); `private` sharing is refused because opentide's saved searches run as `nobody` and could never call it.

### 5. Validation

| Code | Level | Where | Trigger | Message | Failing example | Fixture |
|------|-------|-------|---------|---------|-----------------|---------|
| `splunk_macro_config` | error | configuration | an entry breaks its shape: unknown key, missing `name`, `definition` or `tenants`, blank `definition`, empty `tenants`, `sharing` not `app`/`global`, `errormsg` without `validation`, wrong type | `macros[0]: unknown key status` | `sharing = "private"` | [unknown-key](../fixtures/platforms/splunk-macros/invalid/splunk-macros-unknown-key.toml), [tenants-missing](../fixtures/platforms/splunk-macros/invalid/splunk-macros-tenants-missing.toml), [definition-blank](../fixtures/platforms/splunk-macros/invalid/splunk-macros-definition-blank.toml), [sharing-private](../fixtures/platforms/splunk-macros/invalid/splunk-macros-sharing-private.toml), [errormsg-alone](../fixtures/platforms/splunk-macros/invalid/splunk-macros-errormsg-alone.toml) |
| `splunk_macro_tenant` | error | configuration | a tenant `splunk.toml` does not configure | `macros[0]: tenant splunk-dr is not a Splunk tenant` | `tenants = ["splunk-dr"]` | [unknown-tenant](../fixtures/platforms/splunk-macros/invalid/splunk-macros-unknown-tenant.toml) |
| `splunk_macro_name` | error | configuration | a name that is not `^[A-Za-z0-9_-]+$` | `corp_hosts(1): write the name without its argument count` | `name = "corp_hosts(1)"` | [name-arity](../fixtures/platforms/splunk-macros/invalid/splunk-macros-name-arity.toml) |
| `splunk_macro_args` | error | configuration | an argument name not `^[A-Za-z0-9_-]+$`, or given twice | `argument field appears twice` | `args = ["field", "field"]` | [args-duplicate](../fixtures/platforms/splunk-macros/invalid/splunk-macros-args-duplicate.toml), [args-name](../fixtures/platforms/splunk-macros/invalid/splunk-macros-args-name.toml) |
| `splunk_macro_duplicate` | error | configuration | two enabled entries of one (name, arity, app) on a tenant, or two global entries of one (name, arity) | `corp_windows_auth in app search twice on splunk-prod` | two `corp_windows_auth` on `splunk-prod` | [duplicate](../fixtures/platforms/splunk-macros/invalid/splunk-macros-duplicate.toml), [global-twice](../fixtures/platforms/splunk-macros/invalid/splunk-macros-global-twice.toml) |
| `splunk_macro_cycle` | error | configuration; rule | entries that call each other on a tenant; an expansion reaching a macro being expanded | `corp_a calls itself through corp_b` | `corp_a` calls `corp_b`, which calls `corp_a` | [cycle](../fixtures/platforms/splunk-macros/invalid/splunk-macros-cycle.toml) |
| `splunk_macro_definition` | error | configuration (engine) | a definition or `validation` that does not parse standalone | the engine's message, on the entry | `definition = "index=main \| \| stats"` | engine |
| `splunk_macro_call` | error | rule | a call that is not `name` or `name(args)`: unclosed backtick, empty argument, unbalanced parentheses or quotes | `unclosed macro call` | `` `corp_hosts(a`` | [resolution.json](../fixtures/platforms/splunk-macros/resolution.json) |
| `splunk_macro_unknown` | error with a snapshot, warning without | rule | a call no step of the resolution holds | `macro corp_x is not defined on splunk-prod` | `` `corp_no_such_macro` `` | resolution.json |
| `splunk_macro_arity` | error; warning when only the catalogue knows the name | rule | the name exists, visible, with another argument count | `corp_process_by_user takes 2 arguments, called with 1` | `` `corp_process_by_user(alice)` `` | resolution.json |
| `splunk_macro_not_deployed` | error | rule | the file defines the call only for other tenants | `corp_process_by_user(2) is defined for splunk-prod, not splunk-es` | the rule on `splunk-es` | resolution.json |
| `splunk_macro_not_visible` | error | rule | the file or snapshot holds it only app-shared in another app | `soc_private_helper is shared in app corp_soc only` | `` `soc_private_helper` `` from `search` | resolution.json |
| `splunk_macro_depth` | error | rule | an expansion nested deeper than 16 | `macro expansion deeper than 16` | a chain of 17 macros | test |
| `splunk_macro_expansion` | error | rule (engine) | the SPL engine's error inside an expansion | `in corp_x (expanded): <engine message>` | a definition ending in a stray pipe, called before `\| stats` | engine |
| `splunk_macro_adopted` | log record at WARNING | preflight, [RFC 0041](0041-pull-request-staging.md) | a pull-request run binds a macro the inflight record names and the tenant holds | `corp_x adopted on splunk-staging` | a rerun of a pull request | added by RFC 0041 |
| `splunk_macro_lookup_failed` | error | preflight, [RFC 0041](0041-pull-request-staging.md) | the read of the stanza fails; nothing is written, never a create | `could not read corp_x on splunk-staging` | a `500` on the stanza `GET` | added by RFC 0041 |
| `splunk_macro_name_taken` | error; offline only with a snapshot | preflight, snapshot | the identity is on the tenant, unrecorded | `corp_x already exists in app search on splunk-prod and opentide did not create it` | an ESCU macro's name | live |
| `splunk_macro_unconfirmed` | error | deploy | a create with no answer or a `5xx`, and a read that does not show it | `create of corp_x unconfirmed` | a timeout on create | live |
| `splunk_macro_failed` | error | deploy | a write refused (`400`); callers held back | Splunk's message | a rejected definition | live |
| `splunk_macro_changed` | warning | deploy | written on the tenant since the last deploy | `corp_x was changed on splunk-prod since the last deploy; overwritten` | an edit in Splunk Web | live |
| `splunk_macro_overwritten` | error | deploy | the read-back shows other content than sent | `corp_x changed during the deploy` | an edit between write and read-back | live |
| `splunk_macro_recreated` | warning | deploy | the recorded stanza was gone | `corp_x was missing and was created again` | a delete in Splunk Web | live |
| `splunk_macro_retirable` | warning | deploy | a recorded macro the file no longer holds for the tenant | `corp_x is no longer in splunk.toml; retire with --retire-definitions` | an entry removed | live |
| `splunk_macro_retire_skipped` | warning | retire | a saved search of the run failed or was held back | `retiring skipped on splunk-prod` | a failed rule in the run | live |
| `splunk_macro_unverified` | error | retire | no committed snapshot | `sync splunk before retiring macros` | retire before the first sync | live |
| `splunk_macro_in_use` | error | retire | something still calls it | `corp_x is called by saved search Y` | a console search calling it | live |
| `splunk_macro_managed` | error | retire | `acl.removable` false: an app ships it | `corp_x is shipped by app A and is not deleted` | an adopted ESCU `*_filter` macro | live |
| `splunk_snapshot_drift` | error | `sync splunk --check` | the committed snapshot differs from the tenant | `snapshot of splunk-prod is out of date` | a macro added in Splunk Web | live |

Generic codes the entries can raise: `deployment_state_shape` (the state file, [deployment-state](../specs/deployment-state.md)), `deployment_state_unpersisted` (a create in a run that cannot keep state), and the saved searches' transport failures.

### 6. Derived fields

Deploy derives the stanza name (`name`, then `(n)` when `args` has `n` names), `args` joined with commas, `iseval` as `1`/`0`, the namespace from `app` (or the tenant's), and the ACL from `sharing` with owner `nobody` and the `perms` the read holds. There are no tags, no severity, no ATT&CK: a macro is not a rule. `tenants` and `enabled` are never sent.

### 7. Request

YAML-to-wire, for an entry on a tenant:

| Entry | Wire |
|-------|------|
| `name`, `args` | `name=<name>` or `name=<name>(<n>)` on create; the stanza in the path after |
| `args` | `args=<a1>,<a2>` (omitted on a create with none; sent empty on update) |
| `definition` | `definition` |
| `iseval` | `iseval=1` or `0` |
| `validation`, `errormsg`, `description` | each as written (omitted on create when empty; sent on update) |
| `app` | the path `/servicesNS/nobody/<app>/…` |
| `sharing` | `POST …/<stanza>/acl` with `owner=nobody`, `sharing`, and the read's `perms.read`, `perms.write` |

Every request carries `Authorization: Bearer <token>` and `output_mode=json`; bodies are form-encoded. The first deploy of the complete file to `splunk-prod` sends, callee first, the global macro ([golden](../fixtures/platforms/splunk/splunk-macro-global.create.api.json)):

```json
{
  "method": "POST",
  "path": "/servicesNS/nobody/search/configs/conf-macros",
  "query": {
    "output_mode": "json"
  },
  "content_type": "application/x-www-form-urlencoded",
  "body": {
    "name": "corp_windows_process",
    "definition": "index=wineventlog sourcetype=\"XmlWinEventLog:Security\" EventCode=4688",
    "iseval": "0",
    "description": "Windows process creation events. Owner: detection engineering."
  }
}
```

The read-back shows `acl.sharing` `app`, so its sharing ([golden](../fixtures/platforms/splunk/splunk-macro-global.acl.api.json)), with the `perms` the read-back held:

```json
{
  "method": "POST",
  "path": "/servicesNS/nobody/search/configs/conf-macros/corp_windows_process/acl",
  "query": {
    "output_mode": "json"
  },
  "content_type": "application/x-www-form-urlencoded",
  "body": {
    "owner": "nobody",
    "sharing": "global",
    "perms.read": "*",
    "perms.write": "admin,power"
  }
}
```

Then the caller ([golden](../fixtures/platforms/splunk/splunk-macro-args.create.api.json)):

```json
{
  "method": "POST",
  "path": "/servicesNS/nobody/search/configs/conf-macros",
  "query": {
    "output_mode": "json"
  },
  "content_type": "application/x-www-form-urlencoded",
  "body": {
    "name": "corp_process_by_user(2)",
    "definition": "`corp_windows_process` user=\"$user$\" process_name=\"$process$\"",
    "args": "user,process",
    "iseval": "0",
    "validation": "len(\"$process$\") > 0",
    "errormsg": "process must not be empty",
    "description": "Process creations by one user on the corporate Windows hosts."
  }
}
```

A later change to the entry reads the stanza ([answer](../fixtures/platforms/splunk/splunk-macro-args.get.json)), then sends every managed key ([golden](../fixtures/platforms/splunk/splunk-macro-args.update.api.json)):

```json
{
  "method": "POST",
  "path": "/servicesNS/nobody/search/configs/conf-macros/corp_process_by_user%282%29",
  "query": {
    "output_mode": "json"
  },
  "content_type": "application/x-www-form-urlencoded",
  "body": {
    "definition": "`corp_windows_process` user=\"$user$\" process_name=\"$process$\"",
    "args": "user,process",
    "iseval": "0",
    "validation": "len(\"$process$\") > 0",
    "errormsg": "process must not be empty",
    "description": "Process creations by one user on the corporate Windows hosts."
  }
}
```

Retiring the global macro, once it has left the file and passed the retire checks ([golden](../fixtures/platforms/splunk/splunk-macro-global.delete.api.json)):

```json
{
  "method": "DELETE",
  "path": "/servicesNS/nobody/search/configs/conf-macros/corp_windows_process",
  "query": {
    "output_mode": "json"
  },
  "content_type": null,
  "body": null
}
```

| Step | Call |
|------|------|
| Preflight, read before update, read back | `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>` |
| Callers, just before a delete | `GET /servicesNS/-/-/saved/searches?search=<name>&count=0`, `GET /servicesNS/-/-/configs/conf-macros?search=<name>&count=0` |
| Snapshot | `GET /servicesNS/-/-/configs/conf-macros?count=0` |

All documented, not probed. `properties/macros` is not used (D9).

### 8. Tenant setup

Macros deploy to the Splunk tenants of `platforms/splunk.toml`, which each entry names; the default app is the tenant's `setup.app`. Nothing new is configured on the tenant. Retiring needs a committed snapshot (`opentide sync splunk`). The token's role must write knowledge objects in each entry's app and change their ACL (and `global` sharing where used): the same role that writes saved searches there, documented, not probed. `opentide doctor --live` reads `GET /servicesNS/nobody/<app>/configs/conf-macros?count=1` per tenant to show that the token can list the app's macros.

```toml
[[tenants]]
name = "splunk-prod"
description = "Splunk Enterprise, production search head"
strategies = ["RELEASE"]
[tenants.setup]
url = "https://splunk.example.com"
port = 8089
app = "search"
token = "$SPLUNK_TOKEN"

[[macros]]
name = "corp_windows_auth"
definition = "index=wineventlog EventCode IN (4624, 4625)"
tenants = ["splunk-prod"]
```

### 9. Deploy lifecycle

**Settled: ordering.** Per tenant, in one run: (1) macros created or updated, callees first, each with its sharing call; (2) saved searches, under splunk-1.0's deploy, deletes and prunes included; (3) macros to retire, only on `--retire-definitions`. A failed macro holds back every saved search that calls it on that tenant, directly or through another macro (`splunk_macro_failed`).

```mermaid
sequenceDiagram
    participant D as opentide deploy
    participant S as Splunk (servicesNS/nobody/app)
    D->>S: GET configs/conf-macros/stanza (preflight)
    alt not there, or another app's
        D->>S: POST configs/conf-macros (create)
    else recorded and changed in the file
        D->>S: POST configs/conf-macros/stanza (update)
    end
    D->>S: GET configs/conf-macros/stanza (read back)
    opt acl.sharing or owner differs
        D->>S: POST configs/conf-macros/stanza/acl
    end
    D->>S: saved searches (create, update, delete)
    opt --retire-definitions, checks pass
        D->>S: GET saved/searches?search=name, configs/conf-macros?search=name
        D->>S: DELETE configs/conf-macros/stanza
    end
```

A macro carries no status. The rule strategies `INERT`, `PREVIEW`, `RELEASE`, `UNIVERSAL`, `DISABLEMENT` and `DELETION` do not apply to it; they apply to the saved searches that call it:

| Run | Macros on the tenant |
|-----|----------------------|
| Full: includes `RELEASE`, not narrowed by `--uuid` or `--file`, not a dry run | Every enabled entry for the tenant created or updated; a recorded macro with no enabled entry reported `splunk_macro_retirable`; deleted only with `--retire-definitions` and the retire checks |
| Narrowed: `--uuid`, `--file`, or a strategy set without `RELEASE` (a `PREVIEW` run, a `UNIVERSAL`-only run) | Only the macros the selected rules call on the tenant, transitively, created or updated; nothing retired, no state entry removed |
| A rule under `DISABLEMENT` or `DELETION` | Its macros are not written for it; they stay as the file says, and a full run reconciles them |
| A rule under `INERT` | Not deployed, so it pulls no macro into a narrowed run |

| The file, for the tenant | State | Calls |
|--------------------------|-------|-------|
| an enabled entry | none | preflight `GET`; create; read back; ACL when needed; record `updated`, `sharing` |
| an enabled entry | present | `GET`; nothing when unchanged; else update, ACL when needed, read back |
| no enabled entry | present | `splunk_macro_retirable`, kept; with `--retire-definitions` and the checks, `DELETE`, then the state entry removed |

**Settled: write safety.** Splunk's configuration endpoints have no version check (documented, not probed): the last writer wins. The state file records `updated` from each read-back; a later `updated` with other content before an update is `splunk_macro_changed` (warning, overwritten); content other than sent in the read-back is `splunk_macro_overwritten`.

**Retries.** No automatic retry of a write. A create with no answer is read once: landed, it is recorded; otherwise `splunk_macro_unconfirmed`, never resent, and the next run's preflight finds it (`splunk_macro_name_taken` until it is adopted by hand). A read that fails is retried as saved-search reads are.

**Settled: retiring** (the issue's "deleted only with an explicit flag and when no deployed saved search uses it"). Splunk does not refuse to delete a macro a saved search calls (documented, not probed), and opentide cannot see every caller, so a macro is never deleted as a side effect. `--retire-definitions` (the flag Falco definitions use, extended) deletes a retirable macro only when no saved search of the run on the tenant failed or was held back, the tenant has a committed snapshot, the stanza is removable, and nothing calls it: no workspace rule or file entry for the tenant, no snapshot macro, and, read live just before the `DELETE`, no saved search or macro of the tenant whose text calls it where it is visible.

**Adoption.** An unrecorded macro, an organisation's own or an app's customisable one (ESCU's `*_filter`), is adopted by writing `{app, name, arity, owner, sharing}` into the state file by hand. Deploy never adopts on its own. A shipped stanza (`acl.removable` false) is updated in the app's `local/`, never deleted (`splunk_macro_managed`; Splunk refuses the delete, probed with ESCU).

**State.** `.opentide/states/splunk-macros/<tenant>.json`, `splunk.macros.state::1.0` ([fixture](../fixtures/deployment/splunk-macros/valid/splunk-prod.json)):

```json
{
  "entries": [
    {
      "app": "search",
      "arity": 2,
      "name": "corp_process_by_user",
      "owner": "nobody",
      "sharing": "app",
      "updated": "2026-12-16T14:02:11+00:00"
    }
  ],
  "schema": "splunk.macros.state::1.0",
  "tenant": "splunk-prod"
}
```

Keyed by (app, name, arity), sorted; argument names are not part of the key. It is deployment state like the Falco state files: committed, replayed by the production write-back, and a create in a run that cannot keep it is refused with `deployment_state_unpersisted`.

**Plan, dry run, and `--json`.** A dry run sends nothing and shows each macro's body per tenant, its place in the order, and whether it is created, updated, unchanged or retirable, from state and the snapshot. `deploy --json` adds per macro and tenant `kind` (`splunk_macro`), `app`, `name`, `arity`, `action` (`create`, `update`, `unchanged`, `retirable`, `retire`), and `callers` for a retirable macro. `--prune` is unchanged: it retires saved searches, never macros.

### 10. Query validation

| Check | Splunk search macros |
|-------|----------------------|
| `opentide validate` | The entries' constraints at configuration load; each rule's calls resolved and its search checked expanded, per tenant ([§11](#11-resolution-and-expansion)) |
| `opentide validate query` | The same, for a rule or a `.spl` file; a file with no tenant resolves against the file's entries for every tenant, with no snapshot |
| `opentide validate query --live` | Unchanged: Splunk parses the search with the tenant's own macros, so a macro the file has not deployed yet is unknown to the tenant |
| `opentide query` | Unchanged: the search is sent as written; Splunk expands it |
| Language server | The same diagnostics in rules and in `splunk.toml`; completion of names from the file and snapshot with their arguments; hover with the definition, its source and the expansion; go to definition into `splunk.toml` |

### 11. Resolution and expansion

**Settled: resolution order** (the issue's fourth question). Per tenant a rule deploys to, with the tenant's `setup.app` as the rule's app: (1) the file's enabled entries for the tenant, the app's own before a global one; (2) the tenant's snapshot, the app's own, then a global one from the app first in ASCII order; (3) only for a tenant without a committed snapshot, the bundled catalogue, by name and arity, with no definition. With a snapshot the catalogue is skipped, since a default the tenant does not serve cannot be used there; it stays the source of hover text. When nothing resolves: `splunk_macro_not_visible`, then `splunk_macro_not_deployed`, then `splunk_macro_arity`, then `splunk_macro_unknown` (an error with a snapshot, a warning without).

**Expansion.** A call is replaced by its definition with `$arg$` substituted as text, everywhere, as Splunk does (D3); calls inside are resolved in the rule's app and expanded, to a depth of 16 (`splunk_macro_depth`), with a cycle an error (`splunk_macro_cycle`). An `iseval` call becomes the string literal `"opentide_iseval_<name>"`; a catalogue-only call stays opaque. The SPL engine parses the result, and each error inside an expansion is reported once at the outermost call, naming the macro chain (`splunk_macro_expansion`). Calls inside double-quoted values are not calls (D6); arguments split at top-level commas, outside quotes and parentheses, trimmed.

[resolution.json](../fixtures/platforms/splunk-macros/resolution.json) holds 17 cases against the complete file and the snapshot of `splunk-prod`, each with its codes and its expansion, among them:

| Case | Tenant | Search | Result |
|------|--------|--------|--------|
| nested, from the file | `splunk-prod` | `` `corp_process_by_user(alice, powershell.exe)` `` | expanded through `corp_windows_process` (the file's text shadows the snapshot's older copy) |
| wrong count | `splunk-prod` | `` `corp_process_by_user(alice)` `` | `splunk_macro_arity`, error |
| catalogue with a snapshot | `splunk-prod` | `` `security_content_summariesonly` `` | `splunk_macro_unknown`, error |
| catalogue without a snapshot | `splunk-es` | the same | resolved, not expanded |
| other tenant only | `splunk-es` | `` `corp_process_by_user(alice, cmd.exe)` `` | `splunk_macro_not_deployed` |
| app-shared elsewhere | `splunk-prod` | `` `soc_private_helper` `` | `splunk_macro_not_visible` |
| quoted | `splunk-prod` | `` message="`corp_no_such_macro`" `` | text, nothing resolved |

### 12. Snapshot

**Settled: snapshot** (the issue's step 4). `opentide sync splunk [--tenant] [--check]`, new, mirrors `sync sysdig`: `.opentide/catalogs/splunk/<tenant>/meta.json` and `macros.json`, read with `GET /servicesNS/-/-/configs/conf-macros?count=0`, read-only on the tenant. Per stanza shared `app` or `global`: `stanza`, `name`, `args`, `definition`, `iseval`, `validation`, `errormsg`, `description`, `app`, `sharing`, `owner`, `removable`, `disabled` ([fixture](../fixtures/platforms/splunk-macros/snapshot/splunk-prod/macros.json)). Private stanzas are left out: no saved search opentide deploys can see them. Whether a stanza is opentide's is not recorded there, the state file says it.

### 13. Fixtures

| Fixture | Proves | Test |
|---------|--------|------|
| [splunk-macros.toml](../fixtures/platforms/splunk-macros/valid/splunk-macros.toml) | Every key; equal to [§2](#2-complete-block) and the spec's example | `test_platform_splunk_macros` |
| [splunk-macros-minimal.toml](../fixtures/platforms/splunk-macros/valid/splunk-macros-minimal.toml) | The smallest entry; equal to [§3](#3-minimal-block) | `test_platform_splunk_macros` |
| [splunk-macros-overload.toml](../fixtures/platforms/splunk-macros/valid/splunk-macros-overload.toml) | One name, three identities (arity, app); a disabled entry is absent | `test_platform_splunk_macros` |
| [tenant.toml](../fixtures/platforms/splunk-macros/tenant.toml) | The two tenants and their apps the fixtures assume | `test_platform_splunk_macros` |
| `fixtures/platforms/splunk-macros/invalid/*.toml` | One code each, on the first line | `test_platform_splunk_macros` |
| [resolution.json](../fixtures/platforms/splunk-macros/resolution.json), [snapshot/splunk-prod/](../fixtures/platforms/splunk-macros/snapshot/splunk-prod/) | Resolution order, codes and levels, expansion text | `test_platform_splunk_macros` (a reference resolver) |
| `fixtures/platforms/splunk/splunk-macro-*.api.json` | The requests of [§7](#7-request), derived from the complete fixture | `test_platform_splunk_macros` |
| [splunk-macro-args.get.json](../fixtures/platforms/splunk/splunk-macro-args.get.json) | A read answer, unchanged against the complete entry | `test_platform_splunk_macros` |
| `fixtures/deployment/splunk-macros/{valid,invalid}/*.json` | The state file and its refusals | `test_platform_splunk_macros`, against `schemas/splunk.macros.state.1.0.schema.json` |
| [fixtures/drift/splunk_search_macro/](../fixtures/drift/splunk_search_macro/) | The drift kind's parity cases and reverse mappings, synthetic | `test_rfc_0024`, `test_platform_splunk_macros` |

### 14. Drift

opentidehq/opentide#3555's last open item. [Drift](../specs/drift.md) 1.15 registers `splunk_search_macro` for `splunk`, and `opentide drift --kind splunk_search_macro` is accepted where 1.14 made any macro kind a usage error:

| Part | Definition |
|------|------------|
| Source | `[[macros]]` of `platforms/splunk.toml`, the enabled entry for the tenant |
| Platform object | `configs/conf-macros/<stanza>` in the entry's app |
| Key | `{app, name, arity}`, as the state file keys it |
| In sync | the deploy's own unchanged check: definition (trailing white space ignored), `args` (split, trimmed), `iseval` (as a boolean), `validation`, `errormsg`, `description`, `acl.sharing`, not disabled |
| Missing | a `404` naming the stanza, or an answer from another app |
| Toward the tenant | a deploy narrowed to the macro's key |
| Toward the repository | a format-preserving edit of the entry's `definition`, `args`, `iseval`, `validation`, `errormsg`, `description`, `sharing` |
| Not expressible | `sharing` `user`, `disabled`, the owner, the app and the name |

A recorded macro with no enabled entry is retirable, not drift (as a Falco base). The fixtures are synthetic.

### 15. Upgrade

Additive: nothing to do. A workspace without `[[macros]]` deploys and validates as before, except that calls are now resolved: a tenant with a committed snapshot (`opentide sync splunk`) turns an unknown macro into an error, and without one it is a warning, so a first sync can surface missing macros. To bring an existing macro under opentide: write its entry with the same name, arguments and app, then adopt it by adding its identity to `.opentide/states/splunk-macros/<tenant>.json` by hand; the next deploy updates it. A workspace that still has `macros` on a `visibility.toml` dataset keeps getting the 0.20.1 refusal: that key is unrelated. No tooling migrates anything.

### 16. Implementation notes

- **opentide PR A (#3554, offline):** the `[[macros]]` model on `SplunkConfiguration`, its constraints, the call scanner, resolution with the snapshot reader, expansion over the SPL engine with span mapping back to the call, the diagnostics pages, and the language server (diagnostics, completion, hover, go to definition).
- **opentide PR B (#3554, online; stacked):** the connector (`configs/conf-macros`, `/acl`), the state file, ordering around saved searches, `--retire-definitions`, `opentide sync splunk`, and the probes of the [test plan](#test-plan) against a Splunk container.
- **opentide PR C (#3555; stacked):** the drift kind, both directions, with this repository's fixtures.
- **Docs and companions:** `docs/cli/deploy.md`, `docs/cli/validate.md`, `docs/cli/sync.md`, `docs/cli/drift.md`, `docs/usage/concepts/platforms.md`, changelog fragments, and the opentidehq/skills Splunk skill.

## Drawbacks

- **Global names come back to Splunk.** A macro is a name every search of its app (or every app) sees; the file owns each identity once per tenant and the preflight refuses one the tenant holds, but a person can still create a clashing macro in Splunk Web between two deploys.
- **Callers opentide cannot see.** Dashboards, other apps' searches, other repositories: the live caller check reads saved searches and macros only. Retiring is the operator's decision.
- **The last writer wins.** No version check on configuration endpoints; an edit between deploy's read and its write is lost (caught only after, by the read-back).
- **Retirable macros accumulate** until someone runs `--retire-definitions`.
- **The snapshot drifts after each macro deploy** until synced again.
- **Unprobed.** The whole wire contract rests on documentation until the test plan runs.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| `platforms/splunk-macros.toml`, a file of its own (the issue's working name) | Falco's separate file was moved into its platform file a release later (#3560); entries name tenants that live in `splunk.toml` |
| One shared `[[macros]]` shape for Sysdig and Splunk | The payloads differ (append and items against arguments, apps and sharing); revisit with a third platform |
| A `name = "corp_proc(1)"` form, as Splunk names stanzas (the issue's first option) | The count would be stated twice, in the name and in `args`, and could disagree; `splunk_macro_name` refuses it |
| `admin/macros` or `data/macros` | Splunk Web's handlers, not in the REST reference; `configs/conf-macros` is documented and what Splunk's SDK uses |
| `properties/macros` | Reported to create unusable stanzas and to disable rather than delete (D9) |
| Expanding macros into the saved search at deploy, as Sysdig expands a block's own macros | The point is one reviewed macro many searches share, and that analysts in Splunk see the call |
| Deleting a macro when it leaves the file | Splunk does not refuse deleting a macro in use, and opentide cannot see every caller |
| Private sharing | The saved searches opentide deploys run as `nobody` and could never call it |
| Keeping the catalogue as a fallback when a snapshot exists | A default the tenant does not serve would pass validation and fail at run time |

## Unresolved questions

No Splunk tenant was available. Each wire behaviour is documented, not probed; the spec takes the position given, and the [test plan](#test-plan) settles it.

1. **Create beside another app's global stanza.** Does `POST servicesNS/nobody/search/configs/conf-macros` with `name=foo` answer `409` when another app shares a global `foo`? *Position:* no, it creates the app's own (D10); a `409` is `splunk_macro_name_taken`.
2. **The ACL call and `perms`.** Does an `/acl` `POST` without `perms.read`/`perms.write` reset them? *Position:* send back what the read held, so nothing changes either way.
3. **`iseval` on the wire.** Stored as `1`/`0` or `true`/`false`? *Position:* send `1`/`0`; compare as a boolean in Splunk's word set.
4. **`validation` and `errormsg`.** Does Splunk evaluate `validation` at expansion and show `errormsg` in a saved search's run? *Position:* as `macros.conf.spec` says (D5); opentide only parses it.
5. **Argument trimming.** Does `` `m(a, b)` `` pass `b` or ` b`? *Position:* trimmed.
6. **Rename.** Can a stanza be renamed through `configs/conf-macros` (`/move`)? *Position:* not used: a rename is a new identity, the old one retirable.
7. **`updated` after a write and after an ACL change.** *Position:* any change of `updated` with different content is `splunk_macro_changed`; an ACL-only change is caught by comparing `sharing`.
8. **Delete of a macro in use.** Does Splunk refuse, or do the callers fail at their next run? *Position:* not refused; callers fail ("cannot be found"); hence the retire checks.
9. **The token's role.** Is the role that writes saved searches into the app enough to write its macros and set `global` sharing? *Position (revised after probe P7, 2026-12-17):* no. A `power` token that writes saved searches gets `403 ... requires capability: admin_all_objects` on every macro write under `servicesNS/nobody`; the token needs `admin_all_objects`. The `403` is reported as `splunk_macro_failed` with Splunk's text. Related probe facts: a create through `servicesNS/nobody` leaves the owner as the token's user, so the `/acl` call (owner `nobody`) always follows a create; an ACL-only call moves `updated`; Splunk has no rename (`name=` on an update creates an empty stanza), so an update never sends `name`.

## Test plan

- **In this repository:** `python -m unittest discover -s scripts -p 'test_*.py'` and `python scripts/validate.py`.
  - `test_platform_splunk_macros` checks the spec's structure and codes, the TOML fixtures against a reference checker, the resolution cases against a reference resolver (codes, levels, expansion text), the request goldens against the complete fixture, the state files against their schema, the snapshot's shape, the drift parity cases against a reference unchanged check, and that this RFC's blocks, requests and code table equal the fixtures.
  - `test_rfc_0024` checks the drift fixtures' layout and the kind; `test_rfc_platform_checklist` checks this RFC.
- **In opentide:** the model and constraints; the scanner on quotes, escapes and nested parentheses; resolution with and without a snapshot, per tenant and app; expansion with span mapping, `iseval`, depth and cycles; the language server; deploy ordering, held-back callers, write safety, the retire checks and adoption against a recorded Splunk double; `sync splunk`; the drift kind both ways.
- **Live, to run before the spec is normative,** on a Splunk Enterprise container (`splunk/splunk:9.4` and 10.x), in a scratch app, on `opentide_scratch_*` names only, cleaned up, each answer recorded into this repository's fixtures:
  - P1 create, read and update through `configs/conf-macros`, with and without `args`; the answer's shape (question 3);
  - P2 a create beside another app's global stanza of the same name (question 1);
  - P3 the `/acl` call to `global` and back, with and without `perms` (question 2), and `updated` after it (question 7);
  - P4 `iseval`, `validation` and `errormsg` on a saved search that calls the macro (questions 3, 4) and argument trimming (question 5);
  - P5 a rename attempt (question 6);
  - P6 delete a macro a saved search calls, then dispatch the search (question 8);
  - P7 the same with a power-user token (question 9);
  - P8 `sync splunk` on a tenant with ES and ESCU installed, and a rule that calls an ESCU macro.

## References

- [opentidehq/opentide#3554](https://github.com/opentidehq/opentide/issues/3554), [#3555](https://github.com/opentidehq/opentide/issues/3555), [#3560](https://github.com/opentidehq/opentide/issues/3560)
- Splunk, `macros.conf` reference, Splunk Enterprise 10.6 Admin Manual, help.splunk.com
- Splunk, REST API Reference: configuration endpoints (`configs/conf-{file}`), access control (`/acl`), pagination and filtering
- Splunk, [splunk-sdk-python](https://github.com/splunk/splunk-sdk-python), `splunklib/client.py` (`Macros`, `Macro`)
- Splunk Answers, "Not able to create Macro with Rest API"; "How to create new MACRO using Rest api"
- [RFC 0029](0029-falco-definitions.md), [sysdig-falco-1.0](../specs/platforms/sysdig-falco-1.0.md): the model mirrored
- [RFC 0024](0024-drift-detection.md), [drift](../specs/drift.md): object kinds
- [RFC 0013](0013-visibility-logsource-is-a-dataset.md), [visibility](../specs/visibility.md): the removed `macros` dataset key
