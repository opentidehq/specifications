---
spec: splunk-macros
version: "1.4"
schema_id: splunk.macros::1.0
status: normative
supersedes: null
---

# Splunk search macros (`[[macros]]` of `splunk.toml`)

## Summary

An organisation's own Splunk **search macros** are configuration of its Splunk tenants, not objects. They live in the Splunk platform file, `.opentide/configurations/platforms/splunk.toml`, beside the tenants, as top-level `[[macros]]` tables, and every entry names the tenants it is defined on. In this spec, "the file" means that array of `platforms/splunk.toml`. Their contract is `splunk.macros::1.0`.

A rule's SPL calls a macro with backticks, `` `name` `` or `` `name(a, b)` ``. Today opentide cannot see through such a call: a macro edited in Splunk can break every saved search that calls it, and the saved searches keep running and stop matching. With this spec:

- **Maintained.** Each entry is one macro, reviewed in git, deployed per tenant through Splunk's management API (`configs/conf-macros`), into one app, with the sharing it declares. A per-tenant state file records what opentide deployed.
- **Validated.** A rule's calls resolve per tenant: the file, then the tenant's snapshot, then the bundled catalogue. The argument count is checked, each definition is parsed by the SPL engine, and the rule's search is checked again with its macros expanded, so a macro that breaks the search where it is used is reported on the rule, at the call.
- **Deployed in order.** Macros deploy before the saved searches that call them. A macro that leaves the file is reported as retirable and deleted only on request, when nothing calls it.

Splunk names a macro's stanza `name` when it takes no argument and `name(n)` when it takes `n`: `corp_hosts` and `corp_hosts(1)` are two macros. On a tenant, a macro's identity is its name, its argument count (its **arity**) and its app.

This is not the `macros` key that opentide 0.20.0 accepted on a `visibility.toml` dataset and 0.20.1 removed ("Splunk macros are not declared", [visibility](../visibility.md)). That key only listed macro names as visible data; nothing deployed or checked them. These entries carry the macro itself: its definition, its arguments, where it lives, and who may call it.

It is normative: the design of [RFC 0033](../../rfcs/0033-splunk-search-macros.md), implemented in opentide by #3993, #3996 and #3997 ([opentidehq/opentide#3554](https://github.com/opentidehq/opentide/issues/3554); drift [#3555](https://github.com/opentidehq/opentide/issues/3555)). Its wire behaviour is taken from Splunk's documentation and SDK and was then probed on Splunk 9.4.18 and 10.6.1.1 ([Unverified](#unverified) says what was not). Applied in splunk-1.0 1.5, deployment-state 1.19, deployment 1.11, workspace 1.16, validation 1.31, configuration 1.6, and drift 1.15.

## Requirements

Configuration load:

- `macros` of `platforms/splunk.toml` MUST be an array of tables, each with only the keys of [`[[macros]]`](#macros). A missing `name`, `definition` or `tenants`, a blank `definition`, an empty `tenants`, a `sharing` other than `app` or `global` (`private` included), an `errormsg` without a non-blank `validation`, a blank `app`, a value of the wrong type, and an unknown key fail with `splunk_macro_config`.
- Every tenant an entry names MUST be a Splunk tenant of `platforms/splunk.toml` (`splunk_macro_tenant`).
- A name MUST match `^[A-Za-z0-9_-]+$`, without an argument count (`splunk_macro_name`): the stanza name is derived from `args`.
- Argument names MUST match `^[A-Za-z0-9_-]+$` and MUST be distinct (`splunk_macro_args`), as `macros.conf` requires.
- Among the enabled entries on a tenant, an identity (name, arity, app) MUST appear at most once, and a (name, arity) MUST have at most one entry with `sharing = "global"` (`splunk_macro_duplicate`).
- On a tenant, the enabled entries MUST NOT call each other in a cycle (`splunk_macro_cycle`).
- Each definition MUST parse standalone ([Definition check](#definition-check)), and so MUST each `validation` (`splunk_macro_definition`).
- An entry with `enabled = false` is read as absent: it defines nothing, and its tenants keep no entry of it.

Validation of rules:

- Every backtick call in a Splunk rule's `query` MUST be resolved for each tenant the rule deploys to, in the order of [Resolution](#resolution), and reported with the codes of that section.
- The rule's search MUST then be checked by the SPL engine with each resolved call expanded ([Expansion](#expansion)). An engine error inside an expansion MUST be reported on the rule, at the call, naming the macro (`splunk_macro_expansion`).
- The language server MUST report the same diagnostics in the rule and in `splunk.toml`.

Deploy:

- The tenant's token MUST hold the capability `admin_all_objects` (probed: a role that writes saved searches but lacks it gets `403` on every macro write). Deploy reports that `403` as `splunk_macro_failed` with Splunk's text.
- Deploy MUST write a macro to a tenant only as an entry of the file, through the requests of [Requests](#requests), with owner `nobody`, into the entry's app.
- Deploy MUST record each macro it creates in the tenant's [state file](#deployment-state) (in a pull or merge request run, in the tenant's inflight record, [Pull-request staging](#pull-request-staging)), and MUST NOT write, delete or adopt a macro that neither records. An identity the tenant already holds unrecorded is `splunk_macro_name_taken`.
- Within a tenant run, deploy MUST write macros before the saved searches that call them, a macro after the macros it calls, and delete macros after the saved searches ([Ordering](#ordering)).
- Deploy MUST NOT delete a macro unless the run retires definitions and the macro passes the [retire checks](#retiring-a-macro).
- Writes MUST follow [Write safety](#write-safety): read just before the write, read back after.

## Definition

### File

The top-level `macros` array of `.opentide/configurations/platforms/splunk.toml` ([splunk-1.0](splunk-1.0.md), [workspace](../workspace.md), [configuration](../configuration.md)), beside its `[[tenants]]` and `[[modifiers]]`, written one `[[macros]]` table per entry. It is optional: without it, the workspace defines no macro. The contract is `splunk.macros::1.0`; the tables carry no `schema` key. `opentide setup --splunk` keeps them when it rewrites the file. There is no separate `splunk-macros.toml`.

```toml
[[tenants]]
name = "splunk-prod"
# [tenants.setup] url, port, app = "search", token ...

[[macros]]
name = "corp_windows_auth"
definition = "index=wineventlog EventCode IN (4624, 4625)"
tenants = ["splunk-prod"]
```

### `[[macros]]`

| Key | Type | Required | Default | Splunk | Description |
|-----|------|----------|---------|--------|-------------|
| `name` | string | yes | — | the stanza name, with `(n)` appended when `args` has `n` names | `^[A-Za-z0-9_-]+$`, without an argument count |
| `args` | array of strings | no | `[]` | `args`, joined with `,` | The argument names, in call order; each `^[A-Za-z0-9_-]+$`, distinct. Their number is the arity |
| `definition` | string | yes | — | `definition` | What a call expands to, non-blank. `$name$` stands for an argument; with `iseval`, an eval expression whose string result is the expansion |
| `iseval` | boolean | no | `false` | `iseval`, sent as `1` or `0` | The definition is an eval expression |
| `validation` | string | no | `""` | `validation` | An eval expression over the arguments; a `false` or null boolean result, or a string result, refuses the call |
| `errormsg` | string | no | `""` | `errormsg` | The message for a boolean `validation` that fails; only with `validation` |
| `description` | string | no | `""` | `description` | Sent, and shown in Splunk Web |
| `app` | string | no | the tenant's `setup.app` | the namespace `servicesNS/nobody/<app>` | The app the macro is written to, non-blank |
| `sharing` | string | no | `app` | the ACL's `sharing` | `app`: visible in its app; `global`: in every app. `private` is refused |
| `tenants` | array of strings | yes | — | none | The Splunk tenants the entry is defined on; non-empty |
| `enabled` | boolean | no | `true` | none | `false` reads the entry as absent |

`tenants` and `enabled` are never sent. The owner is always `nobody`: a create through `servicesNS/nobody` leaves the owner as the token's user (probed), so the sharing call follows every create. An update never sends `name`: Splunk would create an empty stanza of that name (probed; there is no rename). A definition is sent as written: calls in it are not expanded, since they resolve on the tenant.

**Why `private` is refused.** A private macro is visible only to its owner. opentide writes saved searches as `nobody`, app-shared, and they run as their owner, so a private macro could not be called by the searches it exists for.

### Identity, app and sharing

- **Identity.** On a tenant, a macro is (name, arity, app). `corp_hosts` and `corp_hosts(1)` in one app are two macros; one name in two apps is two macros.
- **One app per tenant.** An entry is written to one app on each of its tenants: its `app`, or each tenant's own `setup.app`. A placeholder app (`$SPLUNK_APP`) is resolved as deploy resolves it; offline, an entry without `app` is in the tenant's app whatever the placeholder holds, and an entry whose `app` differs from an unresolved placeholder is in another app.
- **What a rule sees.** A rule's saved search runs in its tenant's `setup.app` ([splunk-1.0](splunk-1.0.md)). A call resolves to a macro of that app, or to a global one of any app; an app-local macro wins over a global one, which is Splunk's own precedence. Among global macros of one (name, arity) in several apps, Splunk's is the app first in ASCII order; the file cannot hold two such ([Constraints](#constraints)), and the snapshot is read in that order.

### Constraints

| Code | Constraint |
|------|------------|
| `splunk_macro_config` | `macros` of `platforms/splunk.toml` is an array of tables. An entry holds only the keys of [`[[macros]]`](#macros); `name`, `definition` and `tenants` are set; `definition` is not blank; `tenants` is a non-empty array of strings; `args` is an array of strings; `iseval` and `enabled` are booleans; `validation`, `errormsg`, `description` and `app` are strings, `app` not blank; `errormsg` is empty unless `validation` is not blank; `sharing` is `app` or `global`. |
| `splunk_macro_tenant` | Every tenant an entry names is a Splunk tenant of `platforms/splunk.toml`. |
| `splunk_macro_name` | The name matches `^[A-Za-z0-9_-]+$`: no argument count, no space, no backtick. |
| `splunk_macro_args` | Each argument name matches `^[A-Za-z0-9_-]+$`, and no name appears twice. |
| `splunk_macro_duplicate` | Among enabled entries on a tenant, no two share a name, an arity and an app; and no two global entries share a name and an arity. |
| `splunk_macro_cycle` | On a tenant, the enabled entries do not call each other in a cycle. A call in a definition resolves, for this check, by the file's step of [Resolution](#resolution) in the entry's own app. |
| `splunk_macro_definition` | The definition parses standalone, and so does a non-blank `validation` ([Definition check](#definition-check)). |

These are configuration errors: `opentide validate`, the language server, and every command that loads the configuration report them, and deploy sends nothing for Splunk while one stands. The language server reports them on the entry in `splunk.toml`.

### Calls

A **call** is text between two backticks in SPL, outside a double-quoted value, where a backslash escapes the next character. Splunk does not expand a call inside a quoted value. Its content, with surrounding white space ignored, is:

- `name`: arity 0;
- `name(a1, …, an)`: arity n, n at least 1. The arguments are split at the commas that are outside double quotes and outside nested parentheses, and each is trimmed. An empty argument, `name()`, unbalanced parentheses or quotes, or a backtick that is never closed, is `splunk_macro_call`.

### Resolution

Per tenant a rule deploys to (the block's `tenants`, else every Splunk tenant), with the tenant's `setup.app` as the rule's app, a call (name, arity) resolves at the first step that holds it:

| Order | Source | Holds |
|-------|--------|-------|
| 1 | The file's enabled entries for the tenant | The entry of identity (name, arity, the rule's app), else the global entry of (name, arity) |
| 2 | The tenant's [snapshot](#snapshot) (`macros.json`) | The stanza of (name, arity) in the rule's app, else the global one, from the app first in ASCII order. Disabled and private stanzas are left out |
| 3 | The bundled catalogue (`data/catalogs/spl/macros.toml`: ES and ESCU names), only for a tenant without a committed snapshot | A name and an arity, from the entry's signature. No definition: the call is not expanded |

With a snapshot, step 3 is skipped: a default the tenant does not serve cannot be used there. The catalogue stays the source of hover text for the names it documents. Step 1 shadows a stanza the snapshot holds for the same identity: the snapshot's copy of a recorded macro is the last deployed one, and the file's text is what the next deploy sends.

When no step holds the call, the first that applies of:

| Code | Level | When |
|------|-------|------|
| `splunk_macro_not_visible` | error | The file defines (name, arity) for the tenant, or the snapshot holds it, only in another app and app-shared: the rule's saved search cannot see it |
| `splunk_macro_not_deployed` | error | The file defines (name, arity) only for other tenants |
| `splunk_macro_arity` | error; a warning when only the catalogue knows the name | A macro of that name the rule can see exists with another arity. Splunk treats `name(1)` and `name(2)` as different macros, so this is an unknown macro that names its likely cause |
| `splunk_macro_unknown` | error with a snapshot, warning without | Otherwise |

Each names the tenant. A rule that deploys to several tenants is reported once per tenant whose resolution fails.

### Expansion

After resolution, the rule's search is expanded and parsed again, per tenant:

1. **Substitution.** A call to a macro of the file or the snapshot is replaced by its definition, with each `$arg$` replaced by the call's argument in that position, as text, everywhere in the definition, quoted values included, as Splunk does. A `$word$` that names no argument stays as written.
2. **Recursion.** The calls in the substituted text are resolved in the rule's app (not the macro's: Splunk expands in the search's namespace) and expanded the same way. A call to an identity already being expanded is `splunk_macro_cycle`; a call nested deeper than 16 expansions is `splunk_macro_depth`. An expansion of one search on one tenant is also bounded: past 10,000 expanded calls (counting calls a stop later undoes) or 1 MiB of added text, the outermost call, and every outermost call after it, stays as written with `splunk_macro_depth`. All are errors at the outermost call.
3. **`iseval`.** A call to an `iseval` macro is replaced by the string literal `"opentide_iseval_<name>"`: its result is computed by Splunk and unknown offline. Its definition is checked as an eval expression ([Definition check](#definition-check)).
4. **Opaque calls.** A call resolved only by the catalogue, or not resolved, stays as written.
5. **The check.** The SPL engine parses the expanded search, with the rule's own checks. Each error whose span falls inside an expansion is reported once, at the outermost call in the rule, as `splunk_macro_expansion`, naming the macro chain and the engine's own code and message. An error outside every expansion is reported as today.

Typical findings: a definition with a stray `|`, which is a fragment alone but ends a command where it is called; unbalanced parentheses or quotes across the call; a fragment valid at the head of a search but not after a pipe. The expansion is also what hover shows for a call.

### Definition check

On the entry, without a rule: each `$arg$` of the definition (and of `validation`) is replaced by the neutral token `opentide_arg`, then a plain definition is parsed as a search fragment (the arguments of a `search` command), and an `iseval` definition and a `validation` as eval expressions. A parse error is `splunk_macro_definition`, on the entry, with the engine's message. A definition that is valid alone but breaks where it is called is found by [Expansion](#expansion), on the rule.

### Deploy to Splunk

#### Requests

Every request goes to the tenant's management URL and port with `Authorization: Bearer <token>` and `output_mode=json`, as saved searches do ([splunk-1.0](splunk-1.0.md)). Bodies are form-encoded (`application/x-www-form-urlencoded`). The stanza name is URL-encoded in a path: `corp_process_by_user(2)` is `corp_process_by_user%282%29`.

| Call | Method and path | Body |
|------|-----------------|------|
| Create | `POST /servicesNS/nobody/<app>/configs/conf-macros` | `name` (the stanza name), `definition`, `args` (when not empty), `iseval`, `validation`, `errormsg`, `description` (each when not empty) |
| Read | `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>` | — |
| Update | `POST /servicesNS/nobody/<app>/configs/conf-macros/<stanza>` | `definition`, `args`, `iseval`, `validation`, `errormsg`, `description`, each sent, empty to clear; and `disabled=0` when the tenant holds the stanza disabled |
| Sharing | `POST /servicesNS/nobody/<app>/configs/conf-macros/<stanza>/acl` | `owner=nobody`, `sharing` (`app` or `global`), and `perms.read` and `perms.write` as the read's `acl.perms` holds them, joined with `,` |
| Delete | `DELETE /servicesNS/nobody/<app>/configs/conf-macros/<stanza>` | — |
| Callers, before a delete | `GET /servicesNS/-/-/saved/searches?search=<name>&count=0` and `GET /servicesNS/-/-/configs/conf-macros?search=<name>&count=0` | — |

A read answers Splunk's entry envelope: `entry[0]` with `name` (the stanza), `updated`, `content` (`definition`, `args`, `iseval`, `validation`, `errormsg`, `description`, `disabled`) and `acl` (`app`, `owner`, `sharing`, `removable`, `perms`). A read in an app's namespace can answer a global stanza of another app: only an entry whose `acl.app` is the identity's app is that identity's stanza; any other is "not there" for it. Splunk's not-found is HTTP 404 with `Could not find object id=<stanza>`; any other 404 is the route, as for saved searches.

`configs/conf-macros` is Splunk's documented endpoint for `macros.conf` stanzas, the one Splunk's own Python SDK uses (`client.Macros`). `admin/macros` and `data/macros`, which Splunk Web's macro pages call, are not used: they are not in the REST reference.

#### Unchanged

A held macro is unchanged when, against what the entry would send: the definition is equal with trailing white space ignored; `args`, split at commas and trimmed, is the same list; `iseval` is the same boolean (Splunk's words for a boolean, as for saved searches: `1`, `t`, `true`, `yes` in any listed case, and `0`, `f`, `false`, `no`, empty); `validation`, `errormsg` and `description` are equal; `acl.sharing` is the entry's `sharing`; `acl.owner` is `nobody`; and `disabled` is false. This is the check deploy skips writes with, and drift's verdict ([Drift](#drift)).

#### Preflight

Before the first write of an entry on a tenant, deploy reads its stanza in its app:

1. **Recorded.** The state file records the identity: a 404 naming the stanza creates it again (`splunk_macro_recreated`, warning); an answer is the read of [Write safety](#write-safety).
2. **Not recorded, not there.** A 404 naming the stanza, or an entry of another app: create.
3. **Not recorded, there.** An entry of this app that the state file does not record is someone else's macro, an app's own (ES, ESCU, the CIM add-on) or one made in Splunk Web: `splunk_macro_name_taken`, error, and nothing is written for the entry. Offline, `splunk_macro_name_taken` is reported from the snapshot: an error on a tenant with a committed snapshot whose `macros.json` holds the identity unrecorded.

#### Adoption

A macro that exists on the tenant and that the state file does not record is adopted by writing it into the tenant's state file by hand, as `{app, name, arity, owner, sharing}`. The next deploy reads it, and from then on updates it like any recorded macro. This is how an organisation brings a macro it already runs, or a customisable macro an app ships (ESCU's `*_filter` macros), under the file. Deploy never adopts on its own, a pull-request run included: it binds a macro it finds only through the inflight record that names it ([Pull-request staging](#pull-request-staging)).

A stanza an app ships in its `default/macros.conf` answers `acl.removable` false. Writing it creates the app's `local/` copy, which Splunk's precedence applies over the default: that is how Splunk documents customising one. Splunk refuses to delete such a stanza through `configs/conf-macros`, the local copy included: `400` `Object id=<stanza> cannot be deleted in config=macros.` (probed on 10.6.1.1 with ESCU). Such a macro is updated, never deleted ([Retiring a macro](#retiring-a-macro)); going back to the app's definition is an update to that definition.

#### Ordering

Per tenant, in one run:

1. Macros created or updated, a macro after every macro of the file its definition calls; for each, its sharing right after its write.
2. Saved searches, under splunk-1.0's deploy, their deletes and prunes included.
3. Then, only when the run retires definitions, macros to retire ([Retiring a macro](#retiring-a-macro)).

A macro that fails holds back, for the run, every saved search that calls it on that tenant, directly or through another macro, with `splunk_macro_failed` naming the macro.

#### Lifecycle

A macro carries no status: the file says what each tenant holds.

- **A full run** (one that includes the `RELEASE` strategy and is not narrowed with `--uuid` or `--file`; not a dry run) reconciles every Splunk tenant it opens with the file, as the table below says.
- **A narrowed run** (narrowed with `--uuid` or `--file`, or by a strategy set without `RELEASE`, such as a `PREVIEW` run) writes only the macros the rules it selects call on the tenant, transitively, creating or updating them as below. It never retires a macro and never removes a state entry. The rule strategies `INERT`, `PREVIEW`, `RELEASE`, `UNIVERSAL`, `DISABLEMENT` and `DELETION` do not apply to macros; `enabled = false`, or removing the tenant or the entry, is how a macro leaves a tenant.

| The file, for the tenant | State | Splunk calls |
|--------------------------|-------|--------------|
| An enabled entry of identity (name, arity, app) | none | Preflight; create; read back; the sharing call when the read-back's `acl.sharing` or `acl.owner` differs; record |
| An enabled entry | present | Read. Nothing when unchanged; else the update and, when the sharing or owner differs, the sharing call, with the write check |
| No enabled entry of the identity | present | Reported as retirable (`splunk_macro_retirable`, warning), kept on the tenant and in state; deleted only when the run retires definitions |

The last row applies in a full run only. In a run that cannot persist state, on a tenant that is production's, it deletes nothing: the macro is kept for the production run (`deployment_state_shard_kept`, [deployment-state](../deployment-state.md#name-keyed-state-in-pull-requests), [opentidehq/opentide#4632](https://github.com/opentidehq/opentide/issues/4632)). The identity holds the app and the arity, so a renamed entry, one whose argument count changes, or one moved to another app, is a new identity: the new macro is created before the saved searches, and the old one becomes retirable. Saved searches that still call the old identity keep working until it is retired.

#### Write safety

Splunk's configuration endpoints have no optimistic concurrency: the last writer wins. The state file records each macro's `updated` as deploy last left it, and deploy:

1. reads the stanza just before its update; an `updated` other than the recorded one, with content other than the file's, means someone wrote it since the last deploy: `splunk_macro_changed` (warning), and deploy overwrites it with the file's content. A state entry with no `updated` (an adopted macro) gives no warning;
2. sends the update, then the sharing call when needed;
3. reads the stanza back: content other than what was sent, judged as [Unchanged](#unchanged) judges it, fails with `splunk_macro_overwritten`;
4. records the read-back's `updated` and `sharing`.

A create with no answer, a timeout, or a `5xx` is followed by a read: a stanza of this app with the content sent is the create landing, whatever its owner (a create through `servicesNS/nobody` leaves the token's user as owner, probed), and the sharing call and a read-back follow; anything else is `splunk_macro_unconfirmed`, error, and nothing is resent. A `409` to a create (the stanza exists) is `splunk_macro_name_taken`. Any other refusal (`400`) fails the macro with `splunk_macro_failed` and Splunk's message. `401`, `403`, unreachable tenants and other answers fail as for saved searches.

#### Retiring a macro

Splunk does not refuse to delete a macro that a saved search calls: the search then fails at its next run ("cannot be found") (documented, not probed). And opentide cannot see every caller: searches in other apps, dashboards, other repositories. So in 1.0 a macro is never deleted as a side effect of its removal from the file: it is reported as retirable, with its known callers, and deleted only when the run is asked to retire definitions (`deploy --retire-definitions`, on a run that includes `RELEASE` and is not narrowed). Even then, only when all of these hold:

1. no saved search of the run on that tenant failed or was held back (otherwise `splunk_macro_retire_skipped`, warning);
2. the tenant has a committed snapshot (otherwise `splunk_macro_unverified`, error);
3. the stanza is removable: `acl.removable` is not false (otherwise `splunk_macro_managed`, error: an app ships it, and Splunk refuses its delete, [Adoption](#adoption));
4. nothing calls it (otherwise `splunk_macro_in_use`, error, naming each caller): no workspace rule that deploys to the tenant and no entry of the file for the tenant resolves a call to its identity; no macro of the snapshot does; and, read live just before the `DELETE`, no saved search and no macro of the tenant whose text holds a backtick call of its name and arity in an app that can see it.

A `DELETE` that answers `404` naming the stanza succeeds. Then the state entry is removed.

#### Deployment state

Macros have no object and no uuid. Each Splunk tenant that holds macros opentide deployed has one state file, `.opentide/states/splunk-macros/<tenant>.json`, committed with the deployment state ([deployment-state](../deployment-state.md#splunk-search-macros-state) 1.19, schema [splunk.macros.state.1.0.schema.json](../../schemas/splunk.macros.state.1.0.schema.json)):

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
    },
    {
      "app": "search",
      "arity": 0,
      "name": "corp_windows_process",
      "owner": "nobody",
      "sharing": "global",
      "updated": "2026-12-16T14:02:09+00:00"
    }
  ],
  "schema": "splunk.macros.state::1.0",
  "tenant": "splunk-prod"
}
```

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `schema` | string | yes | `splunk.macros.state::1.0` |
| `tenant` | string | yes | The tenant, equal to the file's stem |
| `entries` | array | yes | Non-empty; one per macro deploy wrote or a person adopted, sorted by `app`, `name`, then `arity`; an (app, name, arity) appears once |
| `entries[].app` | string | yes | The app the stanza is in |
| `entries[].name` | string | yes | The name, `^[A-Za-z0-9_-]+$`, without the argument count |
| `entries[].arity` | integer | yes | The number of arguments, at least 0 |
| `entries[].owner` | string | yes | `nobody` |
| `entries[].sharing` | string | yes | `app` or `global`, as deploy last left it |
| `entries[].updated` | string | no | The stanza's `updated` as deploy last left it, from a read-back. Absent on an adopted macro until deploy first writes it |

The argument names are not part of the key: they are compared with the file's, and a change of names with the same count is an update. A retirable macro keeps its state entry until it is retired. A file whose `entries` is empty is deleted, not written. Writers write the keys sorted, two-space indented, with one trailing newline, as deployment-state shards.

#### Plan, dry run, and `--json`

A dry run sends nothing: it shows each macro's body per tenant, its place in the order, and, from state and the snapshot, whether it is created, updated, unchanged or retirable. `deploy --json` adds, per macro and tenant, `kind` (`splunk_macro`), `app`, `name`, `arity`, `action` (`create`, `update`, `unchanged`, `retirable`, `retire`), and for a retirable macro `callers`.

#### Snapshot

`opentide sync splunk [--tenant <name>] [--check]` writes a read-only snapshot of each Splunk tenant to `.opentide/catalogs/splunk/<tenant>/`, to be committed, as `sync sysdig` does for Sysdig ([sysdig-1.1](sysdig-1.1.md#tenant-snapshot)). Only `sync` writes it; validate and deploy read it. It reads `GET /servicesNS/-/-/configs/conf-macros?output_mode=json&count=0` and writes nothing to the tenant. `--check` writes nothing and fails with `splunk_snapshot_drift` when the committed snapshot differs from the tenant.

| File | Content |
|------|---------|
| `meta.json` | `tenant`, `url` (scheme, host, port and path only, never credentials), and `taken` (UTC, RFC 3339): when a sync last changed `macros.json` or the tenant's name or URL |
| `macros.json` | `{"macros": [...]}`: per stanza shared `app` or `global`, `stanza`, `name`, `args` (a list), `definition`, `iseval` (a boolean), `validation`, `errormsg`, `description`, `app`, `sharing`, `owner`, `removable` and `disabled`; sorted by `app`, then `stanza`. Private stanzas are left out |

Each file is UTF-8 JSON with sorted keys, two-space indentation, and one trailing newline; a re-sync of an unchanged tenant writes nothing. Whether a stanza is opentide's is not in the snapshot: the state file says it. The snapshot stays the tenant's truth, so a deploy that changes macros leaves the committed snapshot behind until the next sync; a generated production job that deploys macros SHOULD run `sync splunk` after the deploy and commit the snapshot with the state.

### Pull-request staging

A pull or merge request run deploys to a staging tenant ([deployment-state](../deployment-state.md#deploy-decisions), [RFC 0041](../../rfcs/0041-pull-request-staging.md)). Such a run cannot commit the tenant's state file, so it records what it created in an **inflight record** and finds it again on a rerun. A macro has no vendor-assigned id, so this section states what its identity proves and what it does not.

#### The marker

The marker of a macro is its identity (app, name, arity), the key of the state file, which is the stanza `name` (`name` or `name(n)`) in the app. Deploy writes nothing extra: the requests of [Requests](#requests) are unchanged, and no request fixture changes. The identity says that the stanza exists, not who made it: Splunk's `acl.owner` of a create through `servicesNS/nobody` is the token's user, and an app's own macro or one made in Splunk Web looks alike. An identity found on the tenant is therefore never ownership by itself.

#### Ownership

A pull-request run MUST bind to an existing stanza only when the tenant's state file or its inflight record names the identity, and the stanza read for it is in the identity's app (`acl.app`). It MUST NOT adopt a stanza because its identity matches: a macro that a person made on the staging tenant stays theirs, because `retire-staging` deletes what the record names. An identity found on the tenant that no record names is `splunk_macro_name_taken`, as in any other run ([Preflight](#preflight)); a person adopts it as in [Adoption](#adoption), by writing it into the state file.

The state file wins over the inflight record for the same identity, as a deployment shard wins over its inflight id record.

On a tenant that accepts `RELEASE`, a production run reads the record for ownership only. A stanza the record names for a change not known to be closed: an open change, a merged change (as the forge answers, or a stored `merged: true`), or a change the forge was not asked about, since a production job is often not told the change states and a change item carries no version, is the workspace's, not `splunk_macro_name_taken`: production binds it by its identity (app, name, arity), with the app check above, and updates it. An entry for which the forge reports every listed change closed is not the workspace's: it is `retire-staging`'s, and production fails `splunk_macro_name_taken` on it, except an entry this run deploys: when the run's macros file defines that identity (app, name, arity) for the tenant, the entry is the workspace's, with the app check, and production binds it, updates it to the file's content, and writes it into the state file ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)). That is the entry [retire hands to production](#retiring-staging): its identity reached the default branch without its change merging, so retire left it and kept its record entry. A deploy reads the record only for keys its macros file defines, so in a deploy an all-closed entry is always taken and `splunk_macro_name_taken` on it never occurs; that refusal describes only the planning view of a key the file does not define (`validate` and drift) ([opentidehq/opentide#4584](https://github.com/opentidehq/opentide/issues/4584)). Because a production run can persist state, it also writes that macro (identity, `updated`) into the state file, so ownership is where production keeps it; the [fold](#folding-the-record) then drops the record's copy as the same macro once a merged change holds it. On a tenant that only a `PREVIEW` run reaches, the record is that tenant's state. When such a tenant and one that accepts `RELEASE` reach the same backend, each run also binds a macro the other tenant's state file or record names ([tenants of one backend](../deployment-state.md#tenants-of-one-backend), [opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)).

#### A fork, or a run that cannot publish the record

GitHub runs a `pull_request` from a fork without secrets, so `deploy_staging` is skipped for it and nothing reaches the tenant; `pull_request_target` MUST NOT be used to get around that. The limitation below therefore applies to a GitLab or Azure pipeline of a fork, which runs without write access, and to any run whose publish failed (a job without write access, a push that was refused): its inflight record is never published ([deployment-state](../deployment-state.md#name-keyed-state-in-pull-requests)). Its first run creates the macro; a rerun finds it on the tenant, named by neither the state file nor a record, and MUST fail with `splunk_macro_name_taken` on its own macro. This is the stated limitation of strict ownership. The message MUST name the key and the tenant, say that the macro may be one an earlier run of this change created without a record, and say what to do: rerun from a branch of the repository instead of a fork, or delete the macro from its app on the staging tenant and rerun. Deploy MUST NOT take the macro over to make the rerun pass.

#### The lookup

Splunk's identity is exact and its stanza is addressable, so the lookup is the read that [Preflight](#preflight) already makes before the first write of an entry, and no listing is added:

| Item | Value |
|------|-------|
| Call | `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>?output_mode=json` |
| Filter | the stanza name, exact (an entry whose `acl.app` is not the identity's app is "not there") |
| Paging | none: one stanza |
| Cap | none |
| Requests per tenant | one per entry that has no binding, before its first write; none for an entry with a binding that deploy reads anyway ([Lifecycle](#lifecycle)); nothing is cached across entries, as no two entries share an identity |
| Whole-tenant listing | none: `GET /servicesNS/-/-/configs/conf-macros` is read by `opentide sync splunk` and, for the callers of a macro to retire, `saved/searches`; deploy's create path does not read it |

#### Outcomes

Per entry and tenant, with no binding in the state file:

| Inflight record | The read of the stanza | Result | Code | Level |
|-----------------|------------------------|--------|------|-------|
| names the identity | an entry of the app | bound, then updated or left unchanged with [write safety](#write-safety) | `splunk_macro_adopted` (tenant, app, name, arity) | log record at WARNING; does not raise the warning exit code |
| names the identity | `404` naming the stanza, or an entry of another app | created again, recorded | `splunk_macro_recreated` | warning |
| none | `404` naming the stanza, or an entry of another app | created, recorded in the record | none | none |
| none | an entry of the app | nothing written | `splunk_macro_name_taken` (unchanged) | error |
| any | the read fails: a non-2xx other than the not-found of [Requests](#requests), or an answer that is not Splunk's entry envelope | nothing written, never a create | `splunk_macro_lookup_failed` | error |

An identity is unique in an app, so there is no duplicate code. A `409` to a create is still `splunk_macro_name_taken`. `splunk_macro_unconfirmed` is unchanged: its follow-up read is the same call.

A push run without the `RELEASE` strategy cannot persist state either, and it records nowhere: no state file, no inflight record, and so no retire ([deployment-state](../deployment-state.md#the-run-cannot-persist-state)). That is a stated limitation. Staging deploys run from pull or merge requests, which is what `opentide setup` generates; a macro that a push run without `RELEASE` created on a tenant MUST be removed by hand, because no later run can prove it is opentide's.

#### The inflight record

Per Splunk tenant, `.opentide/inflight/splunk-macros/<tenant>.json`, schema id `splunk.macros.inflight::1.0`, JSON Schema [splunk.macros.inflight.1.0.schema.json](../../schemas/splunk.macros.inflight.1.0.schema.json). It is the format of the [state file](#deployment-state) (`schema`, `tenant`, `entries` with `app`, `name`, `arity`, `owner`, `sharing`, `updated`, sorted as there), plus per entry a `changes` list. The record is needed for two reasons: ownership (a rerun binds only to macros the record names; without it every rerun of a created macro is `splunk_macro_name_taken`), and cleanup (`retire-staging` deletes only what the record names).

```json
{
  "entries": [
    {"app": "search", "arity": 2, "changes": [{"number": 41, "platform": "github", "recorded_at": "2026-12-21T10:15:00+00:00", "url": "https://github.example.test/acme/detections/pull/41"}], "name": "corp_process_by_user", "owner": "nobody", "sharing": "app", "updated": "2026-12-21T10:15:00+00:00"},
    {"app": "search", "arity": 0, "changes": [{"merged": true, "number": 41, "platform": "github", "recorded_at": "2026-12-21T10:15:00+00:00", "url": "https://github.example.test/acme/detections/pull/41"}], "name": "corp_windows_process", "owner": "nobody", "sharing": "global", "updated": "2026-12-16T14:02:09+00:00"}
  ],
  "schema": "splunk.macros.inflight::1.0",
  "tenant": "splunk-prod"
}
```

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `schema` | string | yes | `splunk.macros.inflight::1.0` |
| `tenant` | string | yes | The tenant, equal to the file's stem |
| `entries` | array | yes | Non-empty; one per macro a pull or merge request run created or adopted, sorted by `app`, `name`, then `arity`; an (app, name, arity) appears once |
| `entries[].app`, `name`, `arity`, `owner`, `sharing` | | yes | As in the state file |
| `entries[].updated` | string | no | The stanza's own `updated` as deploy last left it, as in the state file |
| `entries[].changes` | array | yes | One item for each pull or merge request that holds the macro, sorted by `platform` then `number`, one item per change. It MUST NOT be empty: a macro whose last holder closed unmerged is deleted, not kept |
| `entries[].changes[].platform` | string | yes | `github`, `gitlab`, or `azure` |
| `entries[].changes[].number` | integer | yes | The pull request number, or the merge request IID, at least 1 |
| `entries[].changes[].url` | string | yes | The change's URL |
| `entries[].changes[].recorded_at` | string | yes | When the change last deployed to the tenant, a date-time |
| `entries[].changes[].merged` | boolean | no | `true` once the change merged into the default branch; the production fold sets it. Only `true` is valid; absent means the change is open |

An empty `changes` list fails `deployment_state_shape`. A change merged into a base other than the default branch is closed, and never gets `merged`. A change item has no `version`: the `updated` of an entry is Splunk's own timestamp of that stanza, kept as in the state file, and a change deploys no version of its own. There is no `duplicates` list: a macro has no vendor id, so an identity names exactly one stanza on the tenant and no second copy can exist. A record with no entry is deleted, not written. Writers write the keys sorted, two-space indented, with one trailing newline. A record whose `schema` is not `splunk.macros.inflight::1.0`, whose `tenant` differs from the stem, or that breaks the order, identity, or change rules above fails `deployment_state_shape`. The fixtures are in `fixtures/inflight/splunk-macros/` (`valid/` and `invalid/`, one invalid file per rule) and `scripts/inflight_name_keyed_fixtures.py` checks them.

The staging job writes it after its deploy, whenever the deploy started, and publishes it to the default branch as the inflight id records of rules are published ([deployment-state](../deployment-state.md#deploy-decisions)); it overlays `.opentide/states/splunk-macros/` and `.opentide/inflight/splunk-macros/` from the default-branch tip before its dry run and deploy. A run that cannot publish it (a GitLab or Azure fork, a job without write access) still deploys, and its next run reports `splunk_macro_name_taken`, never writing over a stanza it cannot prove its own.

#### Folding the record

The production job folds the record in a `RELEASE` push run, before it deploys, over every record and not only those the push touched. It first sets `merged: true` on each change that merged into the default branch: the forge says so, and only the forge: a change item of a name-keyed entry has no `version`, so without the forge such a change is treated as not merged: the version fallback never marks it merged, and it never displaces anything; the next forge-enabled run, or the scheduled sweep, resolves it. It drops a change merged into another base, as retire does.

Then, only for a macro on a tenant that accepts `RELEASE` whose list holds a merged change, the entry moves into the state file: when the state file has no entry of that identity, the entry moves; when it has one, the record's entry is dropped, because a macro has one stanza per identity and the state file's entry is the same macro (a macro has no vendor id, so nothing is displaced and the record has no `duplicates` or `displaced` list). A macro on a tenant that only a `PREVIEW` run reaches is never folded. It stays in the record as that tenant's state, keeping the newest merged change and every open one. A macro that lists only open changes stays in the record on any tenant. Production then binds from the state file as for any run.

#### Retiring staging

`opentide deploy retire-staging`, with the staging tenant's credentials, removes a change that closed unmerged from every `changes` list of the record. A change merged into a base other than the default branch counts as closed. Retire never writes the state file. A macro whose list became empty (no open holder and no merged holder) is deleted on the tenant, whether or not the default branch holds its identity, after the ownership check: no state file, and no OTHER record's entry, binds the identity, and the stanza read for it is in the identity's app. On a tenant that accepts `RELEASE`, retire also never deletes an identity the fetched default-branch tip would deploy there (an enabled macro of the tip's file for that tenant with the same identity). When the identity is bound by the state file or another record, or the app check fails, retire leaves the stanza on the tenant, removes this record's entry, and logs `staging_retired` as left. When the tip guard applies, retire leaves the stanza and **hands it to production** ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)): it keeps this record's entry, its list holding the closed changes (an emptied list takes back the closed change, as after a refused delete), and logs `staging_retired` as left, naming production. Forgetting it would strand it: the state file never named it, so every production deploy would fail `splunk_macro_name_taken`. Production takes it as its own at its next deploy of the identity and writes it into the state file; the next retire then finds the state file binding the identity and removes the record's entry. If the tip stops defining the identity first, the next retire deletes the stanza after the checks above. Neither leaving nor handing is `staging_retire_failed`, which is only for a delete Splunk refused or an answer retire cannot read, otherwise every sweep would exit 1 forever. Stated limitation: unmerged content left on a tenant that deploys by both strategies is overwritten at that macro's next production deploy, as on any both-strategies tenant today. Otherwise it is deleted with `DELETE /servicesNS/nobody/<app>/configs/conf-macros/<stanza>`, after the closed change's saved searches are deleted; a `404` naming the stanza counts as done, and the entry then leaves the record. A delete that fails is kept and retried (`staging_retire_failed`, error), and a delete is logged as `staging_retired`. A macro that still lists a merged change is kept. `staging_cleanup` commits only `.opentide/inflight/**`.

- A macro that another open or merged change holds stays on the tenant. So does a macro that an entry still in the record, or a saved search or macro on the tenant, calls (`splunk_macro_in_use`, the check of [Retiring a macro](#retiring-a-macro), read live just before the `DELETE`): it is kept and tried again on the next run.
- A macro whose `acl.removable` is false is not deleted (`splunk_macro_managed`); a macro opentide created is removable.
- The scheduled run is a sweep over every record. It also retires the macro of a `PREVIEW`-only tenant whose identity the default branch tip no longer holds, or no longer targets at that tenant, and that no open change lists.

#### Not verified

Not probed on a Splunk tenant: whether a macro created in a pull-request run keeps `acl.owner` as the token's user on every version, which would make a stanza of the staging tenant's other users look alike; whether the `404` of a stanza read in an app's namespace names the stanza in every version (probed on 9.4.18 and 10.6.1.1 only); and the retries Splunk's management API applies to the read (the saved-search client's are assumed). The staging flow itself was not run against a tenant, and no marker inside the stanza (a `description` line) was tried: ownership rests on the record alone, as stated above.

### Query validation

| Check | Splunk search macros |
|-------|----------------------|
| `opentide validate` | The file's constraints at configuration load; each rule's calls resolved and its search checked expanded, per tenant |
| `opentide validate query` (offline) | The same resolution and expansion for a rule or a `.spl` file; a file with no tenant resolves against the file's entries of every tenant and no snapshot |
| `opentide validate query --live` | Unchanged ([validation](../validation.md#query-validation)): Splunk parses the search with the tenant's own macros, so a macro of the file not yet deployed is unknown to the tenant |
| Language server | The same diagnostics in rules and in `splunk.toml`; completion of macro names from the file and the snapshot, with their argument names; hover with the definition and its source (file, snapshot or catalogue) and the expansion; go to definition into the entry of `splunk.toml` |

### Drift

[Drift](../drift.md) registers the kind `splunk_search_macro` for `splunk`:

| Part | Definition |
|------|------------|
| Key | `{app, name, arity}` on a tenant, as the state file `.opentide/states/splunk-macros/<tenant>.json` keys it |
| Expected | What the file's enabled entry for that tenant would send: `args`, `definition`, `iseval`, `validation`, `errormsg`, `description`, `sharing` |
| Read | `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>`. A `404` `Could not find object id=<stanza>`, or an entry of another app, is `missing`; any other `404` is `not_reached` |
| In sync | [Unchanged](#unchanged), the deploy's own check |
| Directions | both |
| Reverse mapping | `definition`, `args` (to a TOML array), `iseval` (to a boolean), `validation`, `errormsg`, `description`, and `sharing` when it is `app` or `global`, to the entry of `platforms/splunk.toml` for that tenant. Not expressible: `sharing` `user`, `disabled` (the entry's `enabled` says whether opentide deploys it), the owner, the app and the name (the identity) |

An entry that names several tenants has one finding per tenant; a write-back that would change it for one tenant only is not expressible, as for Falco definitions. A recorded identity with no enabled entry in a full run is retirable, not drift: a narrowed deploy never deletes a macro, and drift reports it as the note `splunk_macro_retirable`. A fix toward the tenant is a deploy narrowed to the macro's key ([deployment](../deployment.md#narrowed-deploys)). Fixtures: [fixtures/drift/splunk_search_macro/](../../fixtures/drift/splunk_search_macro/), synthetic.

### Diagnostics

| Code | Level | When |
|------|-------|------|
| `splunk_macro_config` | error | `macros`, or an entry, breaks its shape ([Constraints](#constraints)) |
| `splunk_macro_tenant` | error | An entry names a tenant that is not a Splunk tenant of `platforms/splunk.toml` |
| `splunk_macro_name` | error | A name that does not match `^[A-Za-z0-9_-]+$`, such as one with its argument count |
| `splunk_macro_args` | error | An argument name that does not match `^[A-Za-z0-9_-]+$`, or one given twice |
| `splunk_macro_duplicate` | error | Two enabled entries of one identity on a tenant, or two global entries of one name and arity |
| `splunk_macro_cycle` | error | Entries that call each other in a cycle on a tenant; in a rule, an expansion that reaches a macro being expanded |
| `splunk_macro_definition` | error | A definition or `validation` that does not parse standalone |
| `splunk_macro_call` | error | A backtick call that is not `name` or `name(args)`: unclosed, empty argument, unbalanced parentheses or quotes |
| `splunk_macro_unknown` | error with a snapshot, warning without | A call no step of the resolution holds |
| `splunk_macro_arity` | error; a warning when only the catalogue knows the name | A call whose argument count no visible macro of that name has |
| `splunk_macro_not_deployed` | error | A call the file defines only for other tenants |
| `splunk_macro_not_visible` | error | A call the file or the snapshot holds only app-shared in another app |
| `splunk_macro_depth` | error | An expansion nested deeper than 16, or past the expansion budget (10,000 calls or 1 MiB) |
| `splunk_macro_expansion` | error | The SPL engine's error inside an expansion, reported at the call with the macro chain |
| `splunk_macro_name_taken` | error; offline, only with a snapshot | The identity is on the tenant and the state file does not record it |
| `splunk_macro_adopted` | log record at WARNING | A pull-request run bound a macro that the inflight record names ([Pull-request staging](#pull-request-staging)); it does not raise the warning exit code |
| `splunk_macro_lookup_failed` | error | The read of the stanza failed or answered unreadably; nothing is written and no create is sent |
| `splunk_macro_unconfirmed` | error | A create with no answer or a `5xx`, and a read that does not show it landed |
| `splunk_macro_failed` | error | A write was refused; the saved searches that call the macro are held back this run |
| `splunk_macro_changed` | warning | The stanza was written since the last deploy; deploy overwrites it |
| `splunk_macro_overwritten` | error | A read-back shows other content than deploy sent |
| `splunk_macro_recreated` | warning | The recorded stanza was gone and was created again |
| `splunk_macro_retirable` | warning | A recorded macro the file no longer holds for the tenant, kept until a run retires definitions |
| `splunk_macro_retire_skipped` | warning | Retiring skipped: a saved search of the run failed or was held back on that tenant |
| `splunk_macro_unverified` | error | A macro to retire on a tenant with no committed snapshot |
| `splunk_macro_in_use` | error | A macro to retire that something still calls |
| `splunk_macro_managed` | error | A macro to retire that an app ships (`acl.removable` false) |
| `splunk_snapshot_drift` | error | `sync splunk --check`: the committed snapshot differs from the tenant |

### Unverified

The spec was first written without a Splunk tenant, from Splunk's REST reference, `macros.conf.spec` of Splunk Enterprise 10.6 and Splunk's Python SDK. RFC 0033's [test plan](../../rfcs/0033-splunk-search-macros.md#test-plan) was then run on Splunk 9.4.18 and 10.6.1.1 (probes P1 to P7, 2026-12-17) and on 10.6.1.1 with ESCU's macros (2026-12-18): every position held, and the two corrections they found are in the text (the token needs `admin_all_objects`; a create leaves the token's user as the owner). Still not probed: the snapshot of a tenant with Splunk Enterprise Security installed (P8), which needs a licence. A statement marked *documented, not probed* above is one of these.

## Relationships

- [splunk-1.0](splunk-1.0.md) — the saved search, the tenants, `setup.app`
- [workspace](../workspace.md) — `.opentide/configurations/platforms/`, `.opentide/states/splunk-macros/`, `.opentide/catalogs/splunk/`
- [configuration](../configuration.md) — the platform file
- [deployment](../deployment.md) — runs, strategies, `--retire-definitions`, narrowed deploys
- [deployment-state](../deployment-state.md) — the state file, the inflight records, pull-request staging
- [RFC 0041](../../rfcs/0041-pull-request-staging.md) — pull-request staging
- [validation](../validation.md) — configuration errors and query checks
- [drift](../drift.md) — the kind `splunk_search_macro`
- [sysdig-falco-1.0](sysdig-falco-1.0.md) — the same model for Sysdig's Falco macros and lists
- [visibility](../visibility.md) — the removed dataset key `macros`, which this is not
- [RFC 0033](../../rfcs/0033-splunk-search-macros.md) — design, research, and alternatives

## Defaults & overrides

| Key | Default |
|-----|---------|
| `args` | `[]` |
| `iseval` | `false` |
| `validation`, `errormsg`, `description` | `""` |
| `app` | the tenant's `setup.app` |
| `sharing` | `app` |
| `enabled` | `true` |

`tenants` has no default: an entry names its tenants. There is no `opentide new` type for an entry; the entries are edited by hand. opentide reads `[[macros]]` only from the workspace's own `platforms/splunk.toml`; a configuration layer (a parent instance) that sets `[[macros]]` is not read by deploy or validate, and a write-back toward the repository is refused (`layered_entry`) when another layer sets them. A state file that exists but cannot be read is `deployment_state_shape`, never an empty state. A file or state file that the drift plan refuses gives `unreadable` findings of the kind, never a skipped run.

## Examples

In `platforms/splunk.toml`, a macro with arguments that calls a global one, and an `iseval` macro:

```toml
[[macros]]
name = "corp_process_by_user"
args = ["user", "process"]
definition = '`corp_windows_process` user="$user$" process_name="$process$"'
iseval = false
validation = 'len("$process$") > 0'
errormsg = "process must not be empty"
description = "Process creations by one user on the corporate Windows hosts."
app = "search"
sharing = "app"
tenants = ["splunk-prod"]
enabled = true

[[macros]]
name = "corp_windows_process"
definition = 'index=wineventlog sourcetype="XmlWinEventLog:Security" EventCode=4688'
description = "Windows process creation events. Owner: detection engineering."
sharing = "global"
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

A rule's `query` of `` `corp_process_by_user(alice, powershell.exe)` | stats count by host `` is checked on `splunk-prod` as `index=wineventlog sourcetype="XmlWinEventLog:Security" EventCode=4688 user="alice" process_name="powershell.exe" | stats count by host`.

Fixtures, the `[[macros]]` tables of a `platforms/splunk.toml` whose tenants are [tenant.toml](../../fixtures/platforms/splunk-macros/tenant.toml)'s `splunk-prod` (app `search`) and `splunk-es` (app `SplunkEnterpriseSecuritySuite`): [splunk-macros.toml](../../fixtures/platforms/splunk-macros/valid/splunk-macros.toml) (every key), [splunk-macros-minimal.toml](../../fixtures/platforms/splunk-macros/valid/splunk-macros-minimal.toml), [splunk-macros-overload.toml](../../fixtures/platforms/splunk-macros/valid/splunk-macros-overload.toml) (one name, three identities); invalid fixtures under [fixtures/platforms/splunk-macros/invalid/](../../fixtures/platforms/splunk-macros/invalid/), one code each; resolution and expansion cases, [resolution.json](../../fixtures/platforms/splunk-macros/resolution.json), against the snapshot [snapshot/splunk-prod/](../../fixtures/platforms/splunk-macros/snapshot/splunk-prod/); requests under [fixtures/platforms/splunk/](../../fixtures/platforms/splunk/) (`splunk-macro-*.api.json`, and the read answer `splunk-macro-args.get.json`); state files under [fixtures/deployment/splunk-macros/](../../fixtures/deployment/splunk-macros/). `scripts/test_platform_splunk_macros.py` holds them to this spec.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.4 | 2026-12-23 | Errata, with deployment-state 1.46. [Lifecycle](#lifecycle) ([opentidehq/opentide#4632](https://github.com/opentidehq/opentide/issues/4632)): a run that cannot persist state keeps a macro that left the file, also with `--retire-definitions`, on a tenant that is production's. [Ownership](#ownership) ([opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)): two tenants shown to reach one backend bind each other's. |
| 1.3 | 2026-12-23 | Erratum, [retiring staging](#retiring-staging) ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)): a macro the `RELEASE`-tenant guard leaves (its identity reached the default branch without its change merging) is handed to production: retire keeps the record entry with its closed changes, and production, which before failed `splunk_macro_name_taken` on an entry whose changes are all closed, takes such an entry when its own macros file defines the identity for the tenant, updates it, and writes it into the state file. Before, retire forgot the entry and every production deploy failed `splunk_macro_name_taken`. Deployment-state 1.40 says the same.. A deploy reads the records only for keys its file defines, so the all-closed refusal now describes only the planning view (`validate`, drift) (opentidehq/opentide#4584). |
| 1.2 | 2026-12-23 | Erratum, [production reads the record for ownership](#ownership) ([opentidehq/opentide#4383](https://github.com/opentidehq/opentide/issues/4383)): a stanza the record names is the workspace's for a change not known to be closed (open, merged, or not asked about), bound by identity with the app check; an entry whose listed changes the forge reports all closed is `retire-staging`'s and fails `splunk_macro_name_taken`. Worded as in deployment-state 1.33. |
| 1.1 | 2026-12-21 | [Pull-request staging](#pull-request-staging) ([RFC 0041](../../rfcs/0041-pull-request-staging.md); opentidehq/opentide#4228): a pull or merge request run creates, updates, and deletes macros on a staging tenant and records them in `.opentide/inflight/splunk-macros/<tenant>.json`; it binds only to a macro the state file or that record names, and never adopts one by its identity; `splunk_macro_adopted`, `splunk_macro_lookup_failed`; `opentide deploy retire-staging` deletes what a closed, unmerged change created, and never folds. The inflight record is `splunk.macros.inflight::1.0` (schema, fixtures, `scripts/inflight_name_keyed_fixtures.py`), a change item may carry `merged: true` and an entry's `changes` list is never empty, the production fold moves a macro with a merged change into the state file (only on a tenant that accepts `RELEASE`), and production reads the record for ownership only, and writes a macro it bound through a record into the state file. Retire never deletes an identity the fetched default-branch tip would deploy on a tenant that accepts `RELEASE`, and a failed ownership check or that guard leaves the stanza, removes the entry, and logs `staging_retired` as left (`staging_retire_failed` stays for a refused delete or an unreadable answer); stated limitation: unmerged content on a both-strategies tenant is overwritten at the macro's next production deploy. Without the forge a name-keyed change is treated as not merged and never displaces. A push run without `RELEASE` records nowhere. |
| 1.0 | 2026-12-18 | Normative: implemented in opentide by #3993 (offline), #3996 (deploy and `opentide sync splunk`) and #3997 (drift), with the fixes #4027, #4029, #4033 and #4034; RFC 0033 accepted. No change to the requirements. The probes recorded below are reflected in the text ([Unverified](#unverified)). |
| 1.0 (draft) | 2026-12-17 | Draft ([RFC 0033](../../rfcs/0033-splunk-search-macros.md); opentidehq/opentide#3554, #3555): an organisation's Splunk search macros as `[[macros]]` of `platforms/splunk.toml`, each naming its tenants; identity (name, arity, app); resolution through the file, the snapshot and, without a snapshot, the catalogue; validation by expansion; deploy through `configs/conf-macros` with its ACL, before the saved searches; retiring on `--retire-definitions` only; the state file `splunk.macros.state::1.0`; `opentide sync splunk`; the drift kind `splunk_search_macro`. Wire behaviour documented, not probed. |
| 1.0 (draft) review | 2026-12-18 | Aligned with the implementation review: expansion budget, create confirmation whatever the owner, unreadable state is an error, layers not read, `layered_entry`, drift plan issues are `unreadable`. |
| 1.0 (draft) ESCU | 2026-12-18 | Probed on Splunk 10.6.1.1 with ESCU's 2,537 macros (built from splunk/security_content): a stanza an app ships cannot be deleted (`400`), not reverted, so `splunk_macro_managed`'s reason is that refusal. Sync, resolution, expansion, adoption of an ESCU `*_filter` macro, drift and retire held as specified. |
| 1.0 (draft) probes | 2026-12-17 | Probed on Splunk 9.4.18 and 10.6.1.1 (P1 to P7): the token needs `admin_all_objects`; a create leaves the owner as the token's user; an ACL call moves `updated`; no rename exists. Other positions held. |
