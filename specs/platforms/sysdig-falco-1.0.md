---
spec: sysdig-falco
version: "1.5"
schema_id: sysdig.falco::1.0
status: normative
supersedes: ../objects/falco-1.0.md
---

# Sysdig Falco definitions (`[[macros]]` and `[[lists]]` of `sysdig.toml`)

## Summary

An organisation's own Falco **macros** and **lists** for Sysdig Secure are configuration of the Sysdig tenants, not objects. They live in the Sysdig platform file, `.opentide/configurations/platforms/sysdig.toml`, beside the tenants, as top-level `[[macros]]` and `[[lists]]` tables, and every entry names the tenants it is defined on. In this spec, "the file" means those two arrays of `platforms/sysdig.toml`. An entry is either a definition of its own (a **base**) or an **append** to a definition that already exists. Sysdig's `user_known_*` and `user_expected_*` hooks are such definitions, and appending to them is how Sysdig recommends tuning its rules.

Rules name a definition as they name any macro or list. A rule block's own `macros` and `lists` are different: deploy expands them into the one rule that defines them ([sysdig-1.1](sysdig-1.1.md#expansion)). An entry of this file is instead deployed once per tenant, under its name, through `/api/secure/falco/macros` or `/api/secure/falco/lists`, and every rule on that tenant sees it.

Sysdig assigns every entry an integer id, which a per-tenant state file keeps, keyed by the entry's kind, name, and append flag ([Deployment state](#deployment-state)). Definitions deploy before the rules that name them. An append is deleted once its entry or its tenant leaves the file. A base is never deleted automatically in 1.0: it is reported as retirable, and deleted only on request ([Retiring a base](#retiring-a-base)).

This spec replaces the `falco::1.0` object family of [falco-1.0](../objects/falco-1.0.md), withdrawn before any release. It is normative: it is the design of [RFC 0029](../../rfcs/0029-falco-definitions.md), implemented by [opentidehq/opentide#3457](https://github.com/opentidehq/opentide/issues/3457), [#3493](https://github.com/opentidehq/opentide/issues/3493) and [#3560](https://github.com/opentidehq/opentide/issues/3560) (opentide 1.3.0 and 1.3.1). Resolution is applied in sysdig-1.1 1.13, and the deploy rows in sysdig-1.1 1.14 (the deploy requirement and lifecycle), deployment-state 1.16 (the state file), deployment 1.7 (`--retire-definitions`), workspace 1.10, and validation 1.27.

## Requirements

Configuration load:

- `lists` and `macros` of `platforms/sysdig.toml` MUST each be an array of tables, each entry with only the keys its table gives ([`[[lists]]`](#lists), [`[[macros]]`](#macros)). A missing `name` or `tenants`, an empty `tenants`, a macro without a non-blank `condition`, a list without `items`, a macro with `items` or a list with `condition`, an appended list with no item, a value of the wrong type, and an unknown key fail with `sysdig_falco_config`.
- Every tenant an entry names MUST be a Sysdig tenant of `platforms/sysdig.toml` (`sysdig_falco_tenant`).
- A workspace MUST NOT have `.opentide/configurations/platforms/sysdig-falco.toml`, the separate file of draft revisions 1 and 2 (opentide 1.3.0): its presence is a configuration error (`sysdig_falco_file_moved`), and the file is never read. Its entries move unchanged into `platforms/sysdig.toml`.
- A name MUST match `^[A-Za-z_][A-Za-z0-9_]*$` and MUST NOT be a Falco operator or keyword (`falco_definition_name`).
- An appended macro's condition MUST start with the word `and` or `or` (`falco_append_condition`, the code opentide's engine reports for a rule tuning): Sysdig joins a name's entries with a single space, base first.
- Among the enabled entries, a (kind, name, append) MUST appear at most once per tenant, and a macro and a list MUST NOT share a name on a tenant (`sysdig_falco_duplicate`). One name MAY have several entries of one kind and append flag when their tenants are disjoint.
- **One append per name and tenant.** The file holds at most one enabled append to a (kind, name) on a tenant; this is a limit, not an oversight: teams that each want to tune a hook merge their exclusions into that one entry's condition or items. A second is `sysdig_falco_duplicate`.
- On a tenant, the enabled entries MUST NOT name each other in a cycle (`falco_definition_cycle`).
- An entry with `enabled = false` is read as absent: it defines nothing, and its tenants keep no entry of it.

Resolution:

- A bare name in a rule's condition or exception values MUST be resolved for each tenant the rule deploys to, and a bare name in a file macro's condition for each tenant the entry is defined on, in this order: the rule block's own `macros` and `lists`; then the file's enabled entries for that tenant; then the tenant's [snapshot](sysdig-1.1.md#tenant-snapshot); then, only for a tenant without a committed snapshot, the bundled Falco defaults ([Resolution](#resolution)).
- A name that the file defines for another tenant, where no step defines it for a tenant the rule deploys to, MUST fail with `sysdig_falco_not_deployed`, naming that tenant.

Deploy:

- Deploy MUST store each entry's Sysdig id in the tenant's [state file](#deployment-state) (in a pull or merge request run, in the tenant's inflight record, [Pull-request staging](#pull-request-staging)), and MUST NOT take over an entry that neither names: it reads `groups?name=` only for the [preflight](#preflight) and for the lookup of [Pull-request staging](#pull-request-staging), and it binds only an entry that the state file, the inflight record, or a person ([Adoption](#adoption)) names.
- Deploy MUST NOT create, update, or delete an entry Sysdig manages (`origin` `Sysdig`). It MAY append to one.
- Within a tenant run, deploy MUST write definitions before the rules that name them, and delete them after the rules ([Ordering](#ordering)).
- Deploy MUST NOT delete a base unless the run was asked to retire definitions and the base passes the [retire checks](#retiring-a-base). It MUST NOT delete a base on a tenant where a rule failed, was held back, or ended in `sysdig_deploy_partial` in the same run.
- A create that got no answer, or a `5xx`, MUST NOT be resent (`sysdig_create_unconfirmed`): a resent append would add a second, identical entry.
- Writes MUST follow [write safety](#write-safety): read the entry just before a `PUT`, and read it back after. Sysdig does not check a definition's `version` (the last writer wins), so deploy MUST NOT rely on Sysdig to refuse a conflicting write; it compares the `version` it recorded instead.
- A macro's condition MUST be checked offline by the analysis engine before deploy: Sysdig accepts a macro whose fields do not exist ([RFC 0029](../../rfcs/0029-falco-definitions.md), F14). A field that no catalogued source has is `falco_unknown_field`, an error.

## Definition

### File

The top-level `lists` and `macros` arrays of `.opentide/configurations/platforms/sysdig.toml` ([sysdig-1.1](sysdig-1.1.md#tenant-setup), [workspace](../workspace.md)), beside its `[[tenants]]`, written one `[[lists]]` or `[[macros]]` table per entry. Both are optional: without them, the workspace defines no macro or list. Their contract is `sysdig.falco::1.0`; they carry no `schema` key.

```toml
[[tenants]]
name = "sysdig-eu3"
# url, api_token, tags, [tenants.setup] ...

[[macros]]
name = "user_expected_terminal_shell_in_container_conditions"
tenants = ["sysdig-eu3"]
condition = "or proc.pname in (ci_runners)"
append = true

[[lists]]
name = "ci_runners"
tenants = ["sysdig-eu3"]
items = ["gitlab-runner", "buildkite-agent"]
```

A separate `.opentide/configurations/platforms/sysdig-falco.toml` (draft revisions 1 and 2) is refused with `sysdig_falco_file_moved` and never read.

### `[[lists]]`

| Key | Type | Required | Default | Sysdig property | Description |
|-----|------|----------|---------|-----------------|-------------|
| `name` | string | yes | — | `name` (on `/api/secure/falco/lists`) | The list's name |
| `tenants` | array of strings | yes | — | none | The Sysdig tenants the entry is defined on; non-empty, each a tenant of `platforms/sysdig.toml` |
| `description` | string | no | — | none | Why the entry exists: the behaviour, the owner, the review date. Never sent |
| `items` | array of strings or numbers | yes | — | `items.items` | The items, in order; with `append`, at least one. An item that names another list stays a name, as Falco's loader resolves it |
| `append` | boolean | no | `false` | `append` | `true` adds this entry to the list of that name; `false` defines it |
| `enabled` | boolean | no | `true` | none | `false` reads the entry as absent |

### `[[macros]]`

| Key | Type | Required | Default | Sysdig property | Description |
|-----|------|----------|---------|-----------------|-------------|
| `name` | string | yes | — | `name` (on `/api/secure/falco/macros`) | The macro's name |
| `tenants` | array of strings | yes | — | none | As for a list |
| `description` | string | no | — | none | As for a list |
| `condition` | string | yes | — | `condition.condition` | A Falco condition; with `append`, starting with `and` or `or`. A multi-line string is sent with its lines joined by single spaces |
| `append` | boolean | no | `false` | `append` | `true` adds this entry to the macro of that name; `false` defines it |
| `enabled` | boolean | no | `true` | none | As for a list |

A condition is sent as written: names in it are not expanded, since they resolve on the tenant like a rule's.

### Constraints

| Code | Constraint |
|------|------------|
| `sysdig_falco_config` | `lists` and `macros` of `platforms/sysdig.toml` are each an array of tables. An entry holds only its table's keys; `name`, `tenants`, and `condition` (a macro) or `items` (a list) are set; `tenants` is a non-empty array of strings; `items` is an array of strings or numbers, non-empty with `append`; `append` and `enabled` are booleans; `description` is a string. |
| `sysdig_falco_tenant` | Every tenant an entry names is a Sysdig tenant of `platforms/sysdig.toml`. |
| `falco_definition_name` | The name matches `^[A-Za-z_][A-Za-z0-9_]*$` and is not a Falco operator or keyword (`and`, `or`, `not`, `in`, `exists`, `val`, and the operators). |
| `falco_append_condition` | An appended macro's condition starts with the word `and` or `or`. |
| `sysdig_falco_duplicate` | Among enabled entries, no two share a kind, a name, an append flag, and a tenant; no macro and list share a name on a tenant. |
| `falco_definition_cycle` | On a tenant, the enabled entries do not name each other in a cycle (macros through their conditions, lists through their items), so some order deploys them. |

These are configuration errors: `opentide validate`, the language server, and every command that loads the configuration report them, and deploy sends nothing for Sysdig while one stands. sysdig-1.1's `sysdig_definition_name`, `sysdig_definition_duplicate`, and `sysdig_definition_order` stay the codes of a rule block's own `macros` and `lists`.

### Resolution

Per tenant a rule deploys to, a bare name resolves at the first step that holds it:

| Order | Source | Holds |
|-------|--------|-------|
| 1 | The rule block's `macros` and `lists` | Private to the rule, expanded at deploy |
| 2 | The file's enabled bases for the tenant | The organisation's names, each joined with the file's enabled append to it for the tenant, if any. An append alone defines no name |
| 3 | The tenant's snapshot (`macros.json`, `lists.json`) | Every name the tenant serves, with its entry ids, which of them append, and which Sysdig manages ([Snapshot](#snapshot)) |
| 4 | The bundled Falco default macros and lists, only for a tenant without a committed snapshot | Upstream Falco |

The tenants a rule deploys to are those its block's `tenants` names, else every Sysdig tenant of `platforms/sysdig.toml`. A tenant without a committed snapshot is still one of them, and resolves against step 4. With a snapshot, step 4 is skipped: a default the tenant does not serve cannot be used on it.

- **A name the file defines for other tenants only** does not stop resolution: on this tenant it resolves through steps 3 and 4 like any other name. It is `sysdig_falco_not_deployed`, an error naming each such tenant, only when the file defines it for some tenant and no step defines it for a tenant the rule deploys to.
- **An append alone defines no name.** A name with only appends in the file resolves at the step that holds its base. When no step holds a base, the name is unknown in the rule (`falco_unknown_macro` or `falco_unknown_list`), and the append is `sysdig_falco_base_missing`.
- **A name none of the steps defines**, and the file defines for no tenant, is `falco_unknown_macro` or `falco_unknown_list`: an error with a snapshot, naming each tenant whose snapshot lacks it, and a warning without one.

A name's text on a tenant, for hover and for the checks that read it, counts each entry once. It is, joined as Sysdig joins them (a macro's conditions with a single space, a list's items concatenated):

1. the base's own text: the file's base for the tenant, else the snapshot's base entry (the id of the name that is not an append, from the snapshot's per-entry `entries`);
2. the snapshot's appends to the name whose ids the tenant's [state file](#deployment-state) does not record, in id order: Sysdig's, and those someone else made;
3. the file's append for the tenant, if any.

The snapshot's appends that the state file records are the deployed copies of the file's own entries, and are left out: the file's current text stands in for them. A snapshot written before sysdig-1.1 1.13 has no per-entry text; with one, the text is the snapshot's joined text, followed by the file's append only when the state file records no append of the name.

A base of the file shadows the snapshot's text for its name only when the snapshot's entries for that name are the base's own recorded id and appends: the joined text then holds the last deployed copy. Otherwise a base whose name the snapshot holds with another base is `sysdig_falco_name_taken`.

Offline (`opentide validate` and the editor), `sysdig_falco_base_missing` and `sysdig_falco_name_taken` are reported per tenant, as `falco_unknown_macro` and `falco_unknown_list` are: an error naming each tenant that has a committed snapshot, since the snapshot shows the clash or the missing base; a warning naming each tenant without one, since only the bundled defaults stand in for it. Deploy's [preflight](#preflight) reads the tenant live, and both are errors there.

An append resolves to its base in the file, then in the snapshot. Only without a snapshot does it fall back to the bundled Falco defaults, with a warning. An append whose base is in none of them is `sysdig_falco_base_missing`. The engine checks an append by parsing its base's text followed by the append's, as Sysdig joins them; with no base text (a bundled fallback), after the placeholder check `(never_true)`.

A macro's condition is checked with every catalogued source's fields allowed: a macro has no source of its own, and each rule that uses it is checked again on its own source.

### Deploy to Sysdig

#### Requests

| Call | Method and path | Body |
|------|-----------------|------|
| Create a macro | `POST /api/secure/falco/macros` | `{"name", "append", "condition": {"condition"}}` |
| Create a list | `POST /api/secure/falco/lists` | `{"name", "append", "items": {"items"}}` |
| Read | `GET /api/secure/falco/macros/{id}` (lists likewise) | — |
| Update | `PUT /api/secure/falco/macros/{id}` (lists likewise) | the create body, with `id` and the `version` just read |
| Delete | `DELETE /api/secure/falco/macros/{id}` (lists likewise) | — |
| A name's entries | `GET /api/secure/falco/macros/groups?name=<name>` (lists likewise) | — (every entry of the name, each with `id`, `origin`, `append`, `version`) |

These calls were probed on a tenant (RFC 0029, F10 to F16). A created entry answers `200` with its `id`, `version` 1, `origin` `Secure UI`, and `filename` `falco_rules_local.yaml`. An append is an entry of its own; `groups?name=` returns the base first, then the appends in id order. Sysdig is assumed to evaluate the entries as Falco joins them (the base, then the appends by id, a macro's conditions with a single space, a list's items concatenated): the storage order is observed, the evaluation order is not (RFC 0029, F2). `name`, `tenants`, `description`, and `enabled` are never sent.

#### Preflight

Before any write for an entry on a tenant:

1. A **base**'s name is free: `groups?name=` holds no entry that is not an append, other than the one recorded in state (`sysdig_falco_name_taken`). A Sysdig-managed base counts: opentide never redefines one.
2. An **append**'s base exists: `groups?name=` holds an entry that is not an append, or a base of that name is written to the tenant earlier in the same run (`sysdig_falco_base_missing`, and no write). A base retired in the same run counts as absent.
3. The entry recorded in state, when there is one, is not Sysdig-managed (`sysdig_falco_managed`).

Management is judged from each entry's `origin` (`Sysdig`) in the answers of `groups?name=` and `GET`, and offline from the snapshot's `managed` ids.

#### Adoption

An entry that exists on the tenant and that the state file does not record, such as a list made in the console, is adopted by writing it into the tenant's state file by hand, as `{kind, name, append, id}`. The next deploy reads it with `GET`, checks that its name, kind, and append flag match the key and that it is not Sysdig-managed (`sysdig_falco_managed`), and from then on updates it like any recorded entry. Deploy never adopts an entry on its own, a pull-request run included: a base whose name the tenant holds unrecorded is `sysdig_falco_name_taken`. A pull or merge request run binds an entry it finds only through the inflight record that names it ([Pull-request staging](#pull-request-staging)).

#### Ordering

Per tenant, in one run:

1. Entries that are created or updated: lists, then macros; bases before appends of the same name; a list after the lists its items name; a macro after every entry its condition names.
2. Rules, under sysdig-1.1's [lifecycle](sysdig-1.1.md#lifecycle), their deletes and prunes included.
3. Appends that are removed. Then, only when asked, bases to retire ([Retiring a base](#retiring-a-base)).

An entry that fails holds back, for the run, every rule that names it on that tenant, with `sysdig_falco_failed` naming the entry.

#### Lifecycle

An entry carries no status: the file says what each tenant holds.

- **A full run** (one that includes the `RELEASE` strategy and is not narrowed with `--uuid` or `--file`; not a dry run) reconciles every tenant it opens with the file, as the table below says, creates, updates, and removals alike.
- **A narrowed run** (narrowed with `--uuid` or `--file`, or by a strategy set without `RELEASE`, such as a `PREVIEW` run) writes only the entries that the rules it selects name on the tenant, transitively (an entry's condition or items name further entries), creating or updating them as below. It never deletes an append, never removes a state entry, and never retires a base: what the selected rules do not name is left as it is. The rule strategies `INERT`, `PREVIEW`, `RELEASE`, `UNIVERSAL`, `DISABLEMENT`, and `DELETION` do not apply to entries; `enabled = false`, or removing the tenant or the entry, is how an entry leaves a tenant.

| The file, for the tenant | State | Sysdig calls |
|--------------------------|-------|--------------|
| An enabled entry of key (kind, name, append) | none | Preflight; `POST`; the returned id and `version` are recorded |
| An enabled entry | present | `GET` by id. No `PUT` when unchanged; else `PUT` with the `version` read and the write check |
| No enabled entry of the key | present, an append | `DELETE` after the rules; then the state entry is removed |
| No enabled entry of the key | present, a base | Reported as retirable (`sysdig_falco_retirable`, warning), and kept on the tenant and in state; deleted only when the run retires definitions |

The last two rows apply in a full run only. In a run that cannot persist state, on a tenant that is production's, they delete nothing: the entry is kept for the production run (`deployment_state_shard_kept`, [deployment-state](../deployment-state.md#name-keyed-state-in-pull-requests), [opentidehq/opentide#4632](https://github.com/opentidehq/opentide/issues/4632)). A `GET` that answers `404` creates the entry again (`sysdig_falco_recreated`, warning), or, for a key the file no longer holds, removes the state entry. Unchanged means the same condition (trailing white space ignored) or items (in order). The key holds the name, the kind, and the append flag, so a renamed entry, or one that changes kind or append flag, is a new key: the new entry is created before the rules, and the old key is removed after them, as above. Renaming an append therefore leaves both appends on the tenant between the two steps of one run (or until the next full run, after a narrowed one): the hook briefly excludes what both say. This is accepted: an append only widens an exclusion its base already allows, and deleting the old one first would leave a window in which neither applies. A definition's name cannot be changed by a `PUT` (F15), and deploy never sends one that would.

#### Write safety

Sysdig does not check a definition's `version`: a `PUT` with the current `version`, a stale one, or none is applied alike, and `version` rises with each write, so the last writer wins (RFC 0029, F13). The state file therefore records the entry's `version` as deploy last left it, and deploy:

1. reads the entry with `GET` just before its `PUT`; a `version` above the recorded one means someone else wrote it since, and is reported with `sysdig_falco_changed` (warning) before deploy overwrites it with the file's content. A state entry with no `version` (an adopted entry) gives no warning;
2. sends the `PUT` with the `version` it read (harmless, and correct should Sysdig start checking it);
3. reads the entry back: a `version` above the one the `PUT` answered, or content that differs from the body sent (compared as the [lifecycle](#lifecycle) judges unchanged), means someone else wrote it right after, and fails with `sysdig_falco_overwritten`;
4. records the read-back's `version`, as it does after a create;
5. retries a `429` after `Retry-After`, else `X-RateLimit-Reset`, else 5 seconds, up to 3 retries.

#### Retiring a base

Sysdig refuses to delete a macro that a rule names (`400`, `Undefined macro … used in filter`), but it deletes a list that a macro names inside a value list (`proc.name in (list)`): the name then likely reads as a literal value, and the macro silently changes meaning. Deleting a list base also deletes its appends (RFC 0029, F16; not probed for a macro, and assumed alike). And the tenant's rule conditions cannot be read in bulk. So in 1.0 a base is never deleted as a side effect of its removal from the file: it is reported as retirable, with its referrers when any are known, and deleted only when the run is asked to retire definitions (`deploy --retire-definitions`, on a run that includes the `RELEASE` strategy and is not narrowed with `--uuid` or `--file`). Even then, deploy deletes a base only when all of these hold:

1. no rule of the run on that tenant failed, was held back, or ended in `sysdig_deploy_partial` (otherwise `sysdig_falco_retire_skipped`, warning);
2. the tenant has a committed snapshot (otherwise `sysdig_falco_unverified`);
3. no workspace rule that deploys to the tenant, and no entry of the file for the tenant, names it, by the engine's references after block expansion, appends to it included; no macro of the snapshot names it; for a list, no macro of the file or the snapshot holds its name as a bare value in a value list (`in (name)`), which reads as a reference; and `groups?name=`, read live just before the `DELETE`, holds no append someone else made (otherwise `sysdig_falco_in_use`, naming each referrer).

A `DELETE` that answers `404` succeeds. Then the state entry is removed, and with it the state entries of every append of that name and kind on the tenant: Sysdig deletes a base's appends with it (F16). An append of the file to a base that is retired, or that no step of the [resolution](#resolution) holds, is `sysdig_falco_base_missing`, and deploy sends nothing for it. Rules that only the console holds are not seen by these checks: retiring a base is the operator's decision.

#### Failure handling

As sysdig-1.1's [failure handling](sysdig-1.1.md#failure-handling), with the entry's own codes where they differ:

- **Unconfirmed create.** A create with no answer, or a `5xx`, is not resent: `sysdig_create_unconfirmed`, naming the entry. Sysdig may have created it, and a resent append would duplicate it.
- **Refused.** A `400` on a write fails the entry with Sysdig's message, matched case-insensitively as a substring against the table below; any other `400` is `sysdig_falco_failed`.
- **Overwritten.** A read-back that shows a later write than deploy's `PUT`: `sysdig_falco_overwritten`.
- **Unauthorized, unreachable, rate limited, other answers.** `sysdig_tenant_unauthorized`, `sysdig_tenant_unreachable`, `sysdig_rate_limited`, and `sysdig_request_failed`, as for rules.

| Message | Meaning | Code |
|---------|---------|------|
| `could not find the parent` | an append whose base does not exist (observed for a macro; the list message is not probed) | `sysdig_falco_base_missing` |
| `without append flag` | a second base of a name (observed for a macro; the list message is not probed) | `sysdig_falco_name_taken` |
| `Undefined macro` | a `DELETE` that would leave a rule naming a missing macro | `sysdig_falco_in_use` |

#### Deployment state

Entries have no object and no uuid. Each Sysdig tenant that holds entries has one state file, `.opentide/states/sysdig-falco/<tenant>.json`, committed with the deployment state ([deployment-state](../deployment-state.md#sysdig-falco-definitions-state) 1.16, schema [sysdig.falco.state.1.0.schema.json](../../schemas/sysdig.falco.state.1.0.schema.json)):

```json
{
  "entries": [
    {"append": false, "id": "7311", "kind": "list", "name": "ci_runners", "version": 2},
    {"append": true, "id": "7302", "kind": "macro", "name": "user_expected_terminal_shell_in_container_conditions", "version": 1}
  ],
  "schema": "sysdig.falco.state::1.0",
  "tenant": "sysdig-eu3"
}
```

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `schema` | string | yes | `sysdig.falco.state::1.0` |
| `tenant` | string | yes | The tenant, equal to the file's stem |
| `entries` | array | yes | One per entry deploy wrote or a person adopted, sorted by `kind`, `name`, then `append` (`false` first); a (kind, name, append) appears once |
| `entries[].kind` | string | yes | `macro` or `list` |
| `entries[].name` | string | yes | The name, `^[A-Za-z_][A-Za-z0-9_]*$` |
| `entries[].append` | boolean | yes | Whether the entry appends |
| `entries[].id` | string | yes | The entry's Sysdig id, a canonical decimal integer |
| `entries[].version` | integer | no | The entry's `version` as deploy last left it, at least 1: from a create's answer or a read-back. Absent on an adopted entry until deploy first writes it |

The key needs no `GET` to say what an entry is: a dry run reads a removal or a rename from it, and the delete of an append sends no read. A retirable base keeps its state entry until it is retired. A file whose `entries` is empty is deleted, not written. Writers write the keys sorted, two-space indented, with one trailing newline, as deployment-state shards.

#### Plan, dry run, and `--json`

A dry run sends nothing: it shows each entry's body per tenant, its place in the order, and, from state and the snapshot, whether it is created, updated, unchanged, deleted (an append), or retirable (a base). `deploy --json` adds, per entry and tenant, `action` (`create`, `update`, `unchanged`, `delete`, `retirable`, `retire`), `kind`, `name`, `append`, and for a retirable base `referrers`.

#### Snapshot

sysdig-1.1's snapshot records per name in `macros.json` and `lists.json` `ids` (every entry of the name), `appends` (the ids among them that append), and `managed` (the ids among them whose `origin` is `Sysdig`), beside the joined `condition` or `items` (1.11), and `entries`, each entry's own `id` and `condition` or `items` (1.13), so a name's text counts each entry once ([Resolution](#resolution)). The snapshot stays the tenant's truth: a deployed entry appears in it like any other, so a deploy that changes entries leaves the committed snapshot behind, and `sync sysdig --check` reports `sysdig_snapshot_drift` until the next sync.

### Pull-request staging

A pull or merge request run deploys to a staging tenant ([deployment-state](../deployment-state.md#deploy-decisions), [RFC 0041](../../rfcs/0041-pull-request-staging.md)). Such a run cannot commit the tenant's state file, so it records what it created in an **inflight record** and finds it again on a rerun. Entries are keyed by name, not by a vendor-assigned marker, so this section states what the key proves and what it does not.

#### The marker

The marker of an entry is its key (kind, name, append), the key of the state file. Deploy writes nothing extra: `name`, `append`, and the body are what [Requests](#requests) already sends, and no request fixture changes. The key identifies an entry on the tenant, but it does not say who made it: Sysdig answers `origin` `Secure UI` and `filename` `falco_rules_local.yaml` for an entry from deploy and for one made in the console, and a name may hold several appends. A key found on the tenant is therefore never ownership by itself.

#### Ownership

A pull-request run MUST bind to an existing entry only when the tenant's state file or its inflight record names it by id, and the entry read by that id has the same kind, name, and append flag and is not Sysdig-managed (`sysdig_falco_managed`). It MUST NOT adopt an entry because its key matches: an entry that a person made by hand on the staging tenant stays theirs, because `retire-staging` deletes what the record names. A key found on the tenant that no record names is refused as in any other run ([Adoption](#adoption)); a person adopts it as there, by writing `{kind, name, append, id}` into the state file.

The state file wins over the inflight record for the same key, as a deployment shard wins over its inflight id record.

On a tenant that accepts `RELEASE`, a production run reads the record for ownership only. An entry the record names for a change not known to be closed: an open change, a merged change (as the forge answers, or a stored `merged: true`), or a change the forge was not asked about, since a production job is often not told the change states and a change item carries no version, is the workspace's, not `sysdig_falco_name_taken`: production binds it by the record's id, with the checks above (kind, name, append flag, not Sysdig-managed), and updates it; a different id on the tenant under that key is `sysdig_falco_name_taken`. An entry for which the forge reports every listed change closed is not the workspace's: it is `retire-staging`'s, and production fails `sysdig_falco_name_taken` on it, except an entry this run deploys: when the run's definitions file defines that key (kind, name, append flag) for the tenant, the entry is the workspace's, with the same checks, and production binds it, updates it to the file's content, and writes it into the state file ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)). That is the entry [retire hands to production](#retiring-staging): its key reached the default branch without its change merging, so retire left it and kept its record entry. A deploy reads the record only for keys its definitions file defines, so in a deploy an all-closed entry is always taken and `sysdig_falco_name_taken` on it never occurs; that refusal describes only the planning view of a key the file does not define (`validate` and drift) ([opentidehq/opentide#4584](https://github.com/opentidehq/opentide/issues/4584)). Because a production run can persist state, it also writes that entry (kind, name, append, id, version) into the state file, so ownership is where production keeps it; the [fold](#folding-the-record) then drops the record's copy as the same id once a merged change holds it. On a tenant that only a `PREVIEW` run reaches, the record is that tenant's state. When such a tenant and one that accepts `RELEASE` reach the same backend, each run also binds an entry the other tenant's state file or record names ([tenants of one backend](../deployment-state.md#tenants-of-one-backend), [opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)).

#### A fork, or a run that cannot publish the record

GitHub runs a `pull_request` from a fork without secrets, so `deploy_staging` is skipped for it and nothing reaches the tenant; `pull_request_target` MUST NOT be used to get around that. The limitation below therefore applies to a GitLab or Azure pipeline of a fork, which runs without write access, and to any run whose publish failed (a job without write access, a push that was refused): its inflight record is never published ([deployment-state](../deployment-state.md#name-keyed-state-in-pull-requests)). Its first run creates the entry; a rerun finds it on the tenant, named by neither the state file nor a record, and MUST fail with `sysdig_falco_name_taken` on its own entry. This is the stated limitation of strict ownership. The message MUST name the key and the tenant, say that the entry may be one an earlier run of this change created without a record, and say what to do: rerun from a branch of the repository instead of a fork, or delete the macro or list (or append) in Sysdig, on the staging tenant and rerun. Deploy MUST NOT take the entry over to make the rerun pass.

#### The lookup

An entry with no binding in the state file or the inflight record is looked up before anything is written, in every run (local, production, pull request), with the call the [preflight](#preflight) already makes:

| Item | Value |
|------|-------|
| Call | `GET /api/secure/falco/macros/groups?name=<name>` (lists likewise) |
| Filter | `name`, exact, on Sysdig's side; the answer is re-checked client-side, and an entry of another name is dropped |
| Paging | none: the connector reads one answer and sends no paging parameter |
| Cap | none |
| Requests per tenant | one per (kind, name) that holds an entry without a binding; the answer is cached for the run, so a base and its append make one request, not two; a write of the run updates the cached answer |
| Whole-tenant listing | none: `GET /api/secure/falco/macros` and `/lists` are not read by deploy |

The lookup is made only when there is no binding. An entry with a binding is read by its id (`GET .../{id}`), as in [Lifecycle](#lifecycle).

#### Outcomes

Per entry and tenant, with no binding in the state file:

| Inflight record | Tenant, from the lookup or the read by id | Result | Code | Level |
|-----------------|-------------------------------------------|--------|------|-------|
| names an id | holds that id with the key's kind, name, append, not Sysdig-managed | bound, then read and updated like a recorded entry, with [write safety](#write-safety) | `sysdig_falco_entry_adopted` (tenant, kind, name, append, id) | log record at WARNING; does not raise the warning exit code |
| names an id | `GET` by id answers `404` | created again, recorded | `sysdig_falco_recreated` | warning |
| none | a base: no entry | created, recorded in the record | none | none |
| none | a base: an entry of the name | nothing written | `sysdig_falco_name_taken` (unchanged) | error |
| none | an append: no unrecorded append of the name whose text equals what the entry would send | created, recorded in the record | none | none |
| none | an append: one or more unrecorded appends of the name with that text; or, for a base, more than one entry that is not an append | nothing written, every id named | `sysdig_falco_entry_duplicated` | error |
| any | the lookup fails: a non-2xx answer after the retries of [Write safety](#write-safety) (a `429` waits for `Retry-After`, up to 3 retries), or an answer that is not a list of entries | nothing written, never a create | `sysdig_falco_entry_lookup_failed` | error |

An append with different text from the entry's is another team's append: it does not stop the create, as today. `sysdig_falco_entry_duplicated` is the refusal to add a second identical append after a run whose record was lost; the person adopts the existing append by hand, or deletes it. A key held by a state file entry is not looked up: the lifecycle table of [Lifecycle](#lifecycle) applies unchanged.

A push run without the `RELEASE` strategy cannot persist state either, and it records nowhere: no state file, no inflight record, and so no retire ([deployment-state](../deployment-state.md#the-run-cannot-persist-state)). That is a stated limitation. Staging deploys run from pull or merge requests, which is what `opentide setup` generates; an entry that a push run without `RELEASE` created on a tenant MUST be removed by hand, because no later run can prove it is opentide's.

#### The inflight record

Per Sysdig tenant, `.opentide/inflight/sysdig-falco/<tenant>.json`, schema id `sysdig.falco.inflight::1.0`, JSON Schema [sysdig.falco.inflight.1.0.schema.json](../../schemas/sysdig.falco.inflight.1.0.schema.json). It is the format of the [state file](#deployment-state) (`schema`, `tenant`, `entries` with `kind`, `name`, `append`, `id`, `version`, sorted as there), plus per entry a `changes` list and, at the root, the optional `duplicates` and `displaced` lists. The record is needed for two reasons: ownership (a rerun, and the staging job of the next push to the same change, bind only to entries the record names), and cleanup (`retire-staging` deletes only what the record names). Without it, a rerun of a base is refused with `sysdig_falco_name_taken` and a rerun of an append would add a second one.

```json
{
  "displaced": [
    {"append": false, "id": "7090", "kind": "list", "name": "ci_runners"}
  ],
  "duplicates": [
    {"append": false, "id": "7299", "kind": "macro", "name": "ci_build_container"}
  ],
  "entries": [
    {"append": false, "changes": [{"number": 7, "platform": "gitlab", "recorded_at": "2026-12-21T10:15:00+00:00", "url": "https://gitlab.example.test/acme/detections/-/merge_requests/7"}], "id": "7311", "kind": "list", "name": "ci_runners", "version": 2},
    {"append": true, "changes": [{"merged": true, "number": 41, "platform": "github", "recorded_at": "2026-12-21T10:15:00+00:00", "url": "https://github.example.test/acme/detections/pull/41"}], "id": "7302", "kind": "macro", "name": "user_expected_terminal_shell_in_container_conditions", "version": 1}
  ],
  "schema": "sysdig.falco.inflight::1.0",
  "tenant": "sysdig-eu3"
}
```

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `schema` | string | yes | `sysdig.falco.inflight::1.0` |
| `tenant` | string | yes | The tenant, equal to the file's stem |
| `entries` | array | yes | One per entry a pull or merge request run created or adopted, sorted by `kind`, `name`, then `append` (`false` first); a (kind, name, append) appears once, and an `id` appears under at most one of them (one id bound twice would make the fold and `staging_cleanup` ambiguous). May be empty only while `duplicates` or `displaced` is not |
| `entries[].kind`, `name`, `append`, `id` | | yes | As in the state file |
| `entries[].version` | integer | no | The entry's own Sysdig `version` as deploy last left it, as in the state file |
| `entries[].changes` | array | yes | One item for each pull or merge request that holds the entry, sorted by `platform` then `number`, one item per change. It MUST NOT be empty: an entry whose last holder closed unmerged is deleted, not kept |
| `entries[].changes[].platform` | string | yes | `github`, `gitlab`, or `azure` |
| `entries[].changes[].number` | integer | yes | The pull request number, or the merge request IID, at least 1 |
| `entries[].changes[].url` | string | yes | The change's URL |
| `entries[].changes[].recorded_at` | string | yes | When the change last deployed to the tenant, a date-time |
| `entries[].changes[].merged` | boolean | no | `true` once the change merged into the default branch; the production fold sets it. Only `true` is valid; absent means the change is open |
| `duplicates` | array | no | Entries the record replay found in conflict (one record against another), each `{kind, name, append, id}`, sorted by those four, distinct, and never the id of an entry. Absent when there are none; never an empty array |
| `displaced` | array | no | State file entries the production fold displaced, with the same shape and rules as `duplicates`. Absent when there are none; never an empty array |

An empty `changes` list fails `deployment_state_shape`. A change merged into a base other than the default branch is closed, and never gets `merged`. A change item has no `version`: the `version` of an entry is Sysdig's own version of that entry, kept as in the state file, and a change deploys no version of its own. A record with no entry, no duplicate and no displaced entry is deleted, not written. Writers write the keys sorted, two-space indented, with one trailing newline. A record whose `schema` is not `sysdig.falco.inflight::1.0`, whose `tenant` differs from the stem, or that breaks the order, key, or change rules above fails `deployment_state_shape`. The fixtures are in `fixtures/inflight/sysdig-falco/` (`valid/` and `invalid/`, one invalid file per rule) and `scripts/inflight_name_keyed_fixtures.py` checks them.

The staging job writes it after its deploy, whenever the deploy started, and publishes it to the default branch as the inflight id records of rules are published ([deployment-state](../deployment-state.md#deploy-decisions)); it overlays `.opentide/states/sysdig-falco/` and `.opentide/inflight/sysdig-falco/` from the default-branch tip before its dry run and deploy. A run that cannot publish it (a GitLab or Azure fork, a job without write access) still deploys, and its next run is refused or reports `sysdig_falco_entry_duplicated` as above, never creating a second copy.

#### Folding the record

The production job folds the record in a `RELEASE` push run, before it deploys, over every record and not only those the push touched. It first sets `merged: true` on each change that merged into the default branch: the forge says so, and only the forge: a change item of a name-keyed entry has no `version`, so without the forge such a change is treated as not merged and never folds or displaces; the next forge-enabled run, or the scheduled sweep, resolves it. It drops a change merged into another base, as retire does.

Then, only for an entry on a tenant that accepts `RELEASE` whose list holds a merged change, the entry moves into the state file with its `id` and `version`:

- The state file has no entry of that key: the entry moves.
- The state file holds the same `id`: the record's entry is dropped.
- The state file holds another `id` for the key: the record's entry, the merged deployment, replaces the state file's, and the state file's former entry (`kind`, `name`, `append`, `id`) is added to the record's root `displaced` (not to `duplicates`, which holds only ids the record replay found in conflict). A key holds one id per tenant, so the replaced id is a second copy that nothing binds. `staging_cleanup` deletes each `displaced` and each `duplicates` entry on the tenant, whatever any change's state, after it reads the entry by id and finds the same kind, name, and append flag and no Sysdig management (`sysdig_falco_managed`); an entry of another key or a managed one is never deleted, and is dropped from its list with a warning. A `404` counts as done. An id that is by then bound again (by the state file or by an entry of a record) is not deleted either. For `displaced` the state file was the proof of ownership, so retire skips nothing extra beyond those checks; the `duplicates` and entry checks are the same.

An entry on a tenant that only a `PREVIEW` run reaches is never folded. It stays in the record as that tenant's state, keeping the newest merged change and every open one. An entry that lists only open changes stays in the record on any tenant. Production then binds from the state file as for any run.

#### Retiring staging

`opentide deploy retire-staging`, with the staging tenant's credentials, removes a change that closed unmerged from every `changes` list of the record. A change merged into a base other than the default branch counts as closed. Retire never writes the state file. An entry whose list became empty (no open holder and no merged holder) is deleted on the tenant, whether or not the default branch holds its key, after the ownership check:

1. no state file, and no OTHER record's entry or `displaced` or `duplicates` entry, binds the id;
2. the entry is read by id and has the same kind, name, and append flag and no Sysdig management (`sysdig_falco_managed`); a `404` counts as already deleted.

On a tenant that accepts `RELEASE`, retire also never deletes a key the fetched default-branch tip would deploy there (an enabled entry of the tip's definitions file for that tenant with the same kind, name, and append flag). When the id fails the first check, retire leaves the entry on the tenant, removes this record's entry, and logs `staging_retired` as left. When the tip guard applies, retire leaves the entry on the tenant and **hands it to production** ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)): it keeps this record's entry, its list holding the closed changes (an emptied list takes back the closed change, as after a refused delete), and logs `staging_retired` as left, naming production. Forgetting it would strand it: the state file never named it, so every production deploy would fail `sysdig_falco_name_taken`. Production takes it as its own at its next deploy of the key and writes it into the state file; the next retire then finds the state file naming it, which fails the first check, and removes the record's entry. If the tip stops defining the key first, the next retire deletes the entry after the checks above. A handed entry is never `staging_retire_failed`, and the sweep exits 0 for it. It is not `staging_retire_failed`, which is only for a delete Sysdig refused or an answer retire cannot read; otherwise every sweep would exit 1 forever. Stated limitation: unmerged content left on a tenant that deploys by both strategies is overwritten at that entry's next production deploy, as on any both-strategies tenant today.

It is then deleted with `DELETE /api/secure/falco/macros/{id}` (lists likewise), after the closed change's rules are deleted, and leaves the record. The delete is kept and retried (`staging_retire_failed`, error) until it succeeds. An entry that still lists a merged change is kept. `staging_cleanup` commits only `.opentide/inflight/**`.

- An entry that another still-open change holds stays on the tenant, whatever its kind. A binding is held by an open or merged change.
- An **append** entry is retired like any other: no state file or other record binds its id, it is read by id, and only that id is deleted. A narrowed run's rule that it deletes no append does not apply here, because retire deletes only the id a record names. Unmerged appends are not kept.
- A **base** that an entry still in the record or the file names (a macro through its condition, a list through its items), or that Sysdig refuses to delete (`400`, `sysdig_falco_in_use`), is kept, with the referrers when known, and tried again on the next run.
- The scheduled run is a sweep over every record. It also retires the entry of a `PREVIEW`-only tenant whose key the default branch tip no longer holds, or no longer targets at that tenant, and that no open change lists.

A delete, and a leave, is logged as `staging_retired` (a leave says so).

#### Not verified

Not probed on a Sysdig tenant: whether `groups?name=` pages a name with a very large number of entries (the connector reads one answer); whether a list or a macro `groups` answer carries a creator or marker field that would let deploy tell its own entries apart; and whether the delete of a staging base removes the appends of other changes (documented for lists in F16, assumed for macros). The staging flow itself was not run against a tenant. Until it is, ownership rests on the record alone, as stated above.

### Drift

[Drift](../drift.md) registers the kind sysdig_falco_definition for `sysdig`:

| Part | Definition |
|------|------------|
| Key | `{kind, name, append}` on a tenant, as the state file `.opentide/states/sysdig-falco/<tenant>.json` keys it |
| In sync | the entry's condition (trailing white space ignored) or items (in order) equal those the file's enabled entry for that tenant would send ([Lifecycle](#lifecycle)) |
| Read | `GET /api/secure/falco/macros/{id}` or `/api/secure/falco/lists/{id}`, by the id in the state file. A `404` whose body names the id is `missing`; any other `404` is `not_reached` ([sysdig-1.1 Drift read-back](sysdig-1.1.md#drift-read-back)) |
| Directions | both |
| Reverse mapping | a macro's `condition`, and a list's `items`, to the entry of `platforms/sysdig.toml` for that tenant. `description`, `tenants`, `append` and `enabled` are not expressible |

An entry that names several tenants has one finding per tenant. A write-back that would change the entry for one tenant only is not expressible: 1.0 does not split an entry. A key with a state entry and no enabled entry in a full run is `lingering` (an append) or retirable (a base, not drift). A narrowed deploy never deletes a definition, so a `lingering` entry is fixed toward the tenant only by a full run.

### Diagnostics

| Code | Level | When |
|------|-------|------|
| `sysdig_falco_config` | error | `lists` or `macros`, or an entry, breaks its shape ([Constraints](#constraints)) |
| `sysdig_falco_file_moved` | error | `.opentide/configurations/platforms/sysdig-falco.toml` exists: its `[[macros]]` and `[[lists]]` belong in `platforms/sysdig.toml`. The file is not read, and deploy sends nothing for Sysdig while it stands |
| `sysdig_falco_tenant` | error | An entry names a tenant that is not a Sysdig tenant of `platforms/sysdig.toml` |
| `falco_definition_name` | error | A name that is not a Falco identifier, or is a keyword |
| `falco_append_condition` | error | An appended macro's condition does not start with `and` or `or` |
| `sysdig_falco_duplicate` | error | Two enabled entries of one kind, name, and append flag on a tenant (so two appends to one name on a tenant), or a macro and a list of one name on a tenant |
| `falco_definition_cycle` | error | Entries that name each other in a cycle on a tenant |
| `sysdig_falco_not_deployed` | error | A rule names a name the file defines for other tenants only, and no step defines it for a tenant the rule deploys to |
| `sysdig_falco_name_taken` | error; offline, an error with a snapshot and a warning without one | A base whose name the tenant already defines with another base, Sysdig's or an unrecorded one included |
| `sysdig_falco_base_missing` | error; offline, an error with a snapshot and a warning without one | An append with no base on the tenant or in the run |
| `sysdig_falco_managed` | error | The recorded or adopted entry is Sysdig-managed |
| `sysdig_falco_failed` | error | An entry's write was refused; the rules that name it are held back this run |
| `sysdig_falco_overwritten` | error | A read-back after a `PUT` shows a later write: a higher `version` than the `PUT` answered, or other content |
| `sysdig_falco_changed` | warning | The entry's `version` on the tenant is above the recorded one: someone wrote it since the last deploy; deploy overwrites it |
| `sysdig_falco_recreated` | warning | The recorded entry was gone and was created again |
| `sysdig_falco_retirable` | warning | A base the file no longer holds for the tenant, kept until a run retires definitions |
| `sysdig_falco_retire_skipped` | warning | Retiring skipped: a rule of the run failed, was held back, or was partial on that tenant |
| `sysdig_falco_unverified` | error | A base to retire on a tenant with no committed snapshot |
| `sysdig_falco_in_use` | error | A base to retire that something still names; in `retire-staging`, a base kept for the same reason |
| `sysdig_falco_entry_adopted` | log record at WARNING | A pull-request run bound an entry that the inflight record names ([Pull-request staging](#pull-request-staging)); it does not raise the warning exit code |
| `sysdig_falco_entry_duplicated` | error | A create that would add an identical append, or a base that more than one entry holds; nothing is written, and every id is named |
| `sysdig_falco_entry_lookup_failed` | error | `groups?name=` failed or answered unreadably; nothing is written and no create is sent |

## Relationships

- [sysdig-1.1](sysdig-1.1.md) — the rule block, the tenants, the snapshot, write safety, failure handling
- [workspace](../workspace.md) — `.opentide/configurations/platforms/`
- [deployment](../deployment.md) — runs, strategies, `--prune`
- [deployment-state](../deployment-state.md) — the state file, the inflight records, pull-request staging
- [RFC 0041](../../rfcs/0041-pull-request-staging.md) — pull-request staging
- [validation](../validation.md) — configuration errors
- [falco-1.0](../objects/falco-1.0.md) — the withdrawn object family this replaces
- [drift.md](../drift.md) — the kind sysdig_falco_definition
- [RFC 0029](../../rfcs/0029-falco-definitions.md) — design, probes, and alternatives

## Defaults & overrides

| Key | Default |
|-----|---------|
| `append` | `false` |
| `enabled` | `true` |
| `description` | none |

`tenants` has no default: an entry names its tenants. There is no `opentide new` type for an entry; the entries are edited by hand. `opentide setup --sysdig` keeps them when it rewrites `platforms/sysdig.toml`.

## Examples

In `platforms/sysdig.toml`, a list, and an append to Sysdig's hook for *Terminal shell in container*, which that rule excludes with `and not user_expected_terminal_shell_in_container_conditions` (the hook is `(never_true)` until appended to):

```toml
[[lists]]
name = "ci_runners"
tenants = ["sysdig-eu3"]
description = "CI runner processes. Owner: build platform."
items = ["gitlab-runner", "buildkite-agent"]
append = false
enabled = true

[[macros]]
name = "user_expected_terminal_shell_in_container_conditions"
tenants = ["sysdig-eu3"]
description = "CI runners open an interactive shell in build containers on every job. Ticket SEC-1234, reviewed every quarter."
condition = """
or (proc.pname in (ci_runners)
and container.image.repository startswith registry.example.com/ci/)"""
append = true
enabled = true
```

Fixtures, each the `[[lists]]` and `[[macros]]` tables of a `platforms/sysdig.toml` whose tenants are `sysdig-eu3` and `sysdig-us2`: [sysdig-falco.toml](../../fixtures/platforms/sysdig-falco/valid/sysdig-falco.toml) (every key), [sysdig-falco-minimal.toml](../../fixtures/platforms/sysdig-falco/valid/sysdig-falco-minimal.toml), [sysdig-falco-split.toml](../../fixtures/platforms/sysdig-falco/valid/sysdig-falco-split.toml) (one name on disjoint tenants), [sysdig-falco-append-snapshot-base.toml](../../fixtures/platforms/sysdig-falco/valid/sysdig-falco-append-snapshot-base.toml) (an append whose base only the tenant holds); invalid fixtures under [fixtures/platforms/sysdig-falco/invalid/](../../fixtures/platforms/sysdig-falco/invalid/), one code each; requests [sysdig-falco-list.create.api.json](../../fixtures/platforms/sysdig/sysdig-falco-list.create.api.json), [sysdig-falco-list.update.api.json](../../fixtures/platforms/sysdig/sysdig-falco-list.update.api.json), [sysdig-falco-macro-append.create.api.json](../../fixtures/platforms/sysdig/sysdig-falco-macro-append.create.api.json).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.5 | 2026-12-23 | Errata, with deployment-state 1.46. [Lifecycle](#lifecycle) ([opentidehq/opentide#4632](https://github.com/opentidehq/opentide/issues/4632)): a run that cannot persist state keeps an append, and with `--retire-definitions` a base, that left the file on a tenant that is production's. [Ownership](#ownership) ([opentidehq/opentide#4633](https://github.com/opentidehq/opentide/issues/4633)): two tenants shown to reach one backend bind each other's. |
| 1.4 | 2026-12-23 | Erratum, [retiring staging](#retiring-staging) ([opentidehq/opentide#4569](https://github.com/opentidehq/opentide/issues/4569)): an entry the `RELEASE`-tenant guard leaves (its key reached the default branch without its change merging) is handed to production: retire keeps the record entry with its closed changes, and production, which before failed `sysdig_falco_name_taken` on an entry whose changes are all closed, takes such an entry when its own definitions file defines the key for the tenant, updates it, and writes it into the state file. Before, retire forgot the entry and every production deploy failed `sysdig_falco_name_taken`. Deployment-state 1.40 says the same.. A deploy reads the records only for keys its file defines, so the all-closed refusal now describes only the planning view (`validate`, drift) (opentidehq/opentide#4584). |
| 1.3 | 2026-12-23 | Erratum, [ownership](#ownership) ([opentidehq/opentide#4383](https://github.com/opentidehq/opentide/issues/4383)): production treats an entry the record names as the workspace's for a change not known to be closed (open, merged, or not asked about), binding it by the record's id with the existing checks; an entry whose listed changes the forge reports all closed is `retire-staging`'s and fails `sysdig_falco_name_taken`. Worded as in deployment-state 1.33. |
| 1.2 | 2026-12-22 | Inflight record: an `id` appears under at most one entry; a record that binds one id under two (kind, name, append) keys fails `deployment_state_shape` (`fixtures/inflight/sysdig-falco/invalid/id-under-two-keys.json`). With [deployment-state 1.25](../deployment-state.md). |
| 1.1 | 2026-12-21 | [Pull-request staging](#pull-request-staging) ([RFC 0041](../../rfcs/0041-pull-request-staging.md); opentidehq/opentide#4228): a pull or merge request run creates, updates, and deletes entries on a staging tenant and records them in `.opentide/inflight/sysdig-falco/<tenant>.json`; it binds only to an entry the state file or that record names, and never adopts one by its key; `sysdig_falco_entry_adopted`, `sysdig_falco_entry_duplicated`, `sysdig_falco_entry_lookup_failed`; `opentide deploy retire-staging` deletes what a closed, unmerged change created, and never folds; production reads the record for ownership only. The inflight record is `sysdig.falco.inflight::1.0` (schema, with the optional `displaced`, fixtures, `scripts/inflight_name_keyed_fixtures.py`), a change item may carry `merged: true` and an entry's `changes` list is never empty, the production fold moves an entry with a merged change into the state file (only on a tenant that accepts `RELEASE`) and lists a displaced state file id in the new root `displaced` for `staging_cleanup` (`duplicates` keeps only ids the record replay found in conflict), a production run writes an entry it bound through a record into the state file, name-keyed changes without the forge are treated as not merged and never displace, retire never deletes a key the fetched default-branch tip would deploy on a tenant that accepts `RELEASE` and logs `staging_retired` as left when that guard or a failed ownership check applies (stated limitation: unmerged content on a both-strategies tenant is overwritten at its next production deploy), and `retire-staging` deletes an entry whose last holder closed unmerged, an append included. A push run without `RELEASE` records nowhere. The deploy requirement that entries are not found by listing is narrowed to the lookup. |
| 1.0 | 2026-12-18 | Normative: implemented in opentide 1.3.0 and 1.3.1; RFC 0029 accepted. No change to the requirements. |
| 1.0 (draft rev. 5) | 2026-12-13 | [Drift](#drift): the read's not-found signal, and a link to the read-back stated in sysdig-1.1 (drift 1.4). |
| 1.0 (draft rev. 4) | 2026-12-13 | [Drift](#drift): the kind sysdig_falco_definition with its key, in sync, read, and reverse mapping ([RFC 0024](../../rfcs/0024-drift-detection.md)). |
| 1.0 (draft rev. 3) | 2026-12-12 | The entries move into the Sysdig platform file: top-level `[[macros]]` and `[[lists]]` of `.opentide/configurations/platforms/sysdig.toml`, with the same keys, codes, resolution, deploy and state. A separate `platforms/sysdig-falco.toml`, the file of revisions 1 and 2 shipped in opentide 1.3.0, is refused with `sysdig_falco_file_moved` and never read (opentidehq/opentide#3560). `opentide setup --sysdig` keeps the entries when it rewrites the file. |
| 1.0 (draft rev. 2) | 2026-12-12 | Offline, `sysdig_falco_base_missing` and `sysdig_falco_name_taken` follow `falco_unknown_macro`: an error on a tenant with a committed snapshot, a warning on one without; deploy's preflight stays an error. This was "error (warning offline)", which opentide's offline check did not follow for `sysdig_falco_base_missing` (opentidehq/opentide#3493 audit). |
| 1.0 (draft) | 2026-12-11 | Draft ([RFC 0029](../../rfcs/0029-falco-definitions.md), rewritten): an organisation's Falco macros and lists are tenant configuration, `[[lists]]` and `[[macros]]` in `.opentide/configurations/platforms/sysdig-falco.toml`, each entry naming its tenants, replacing the `falco::1.0` object family of [falco-1.0](../objects/falco-1.0.md), withdrawn before any release. Resolution per tenant; deploy keyed per tenant by (kind, name, append) in `.opentide/states/sysdig-falco/<tenant>.json`, with no uuid and no replacement record. The deploy design of falco-1.0 (requests, preflight, ordering, write safety, retiring a base, failure handling) is kept. |
