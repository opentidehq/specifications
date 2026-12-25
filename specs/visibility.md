---
spec: visibility
version: "1.4"
schema_id: visibility::1.0
status: normative
supersedes: null
---

# Visibility

## Summary

`visibility.toml` describes what a workspace can see: the assets that produce logs, the log sources that hold them, and the external detectors that already cover parts of the environment. Objectives name log sources (`signals[].data.logsources`, or `requirements[].data.logsources` on `objective::2.0`).

A log source's `name` **is its dataset**: the KQL table for Sentinel and Defender for Endpoint, the sourcetype for Splunk, the index pattern for Elastic. A log source may list the dataset's columns, keyed by column name, and the query checks treat them like the columns of a table they ship.

## Requirements

### File

- The file MUST be `.opentide/configurations/visibility.toml` ([configuration.md](configuration.md)). Its top level MUST hold only `assets`, `logsources` and `detectors`, each an array of tables. `logsources` MUST be present.
- An implementation MUST accept a file that starts with a UTF-8 byte-order mark.

### Log sources

- A log source MUST set `name`, `description` and `system`, and MAY set `tenants`, `assets`, `references` and `columns`. Any other key MUST fail validation.
- `name` MUST NOT be empty or whitespace-only. Names MUST be unique per `system`; the same name MAY appear under two systems (`DeviceEvents` under `sentinel` and `microsoft_defender`).
- The opentide 0.20.0 keys `tables`, `indexes`, `sourcetypes`, `macros`, `indices`, `data_views` and `ecs` MUST fail validation, with a message that says what replaces the key: one log source per table, sourcetype or index pattern, named after it.

### Columns

- `columns` MUST be a table keyed by column name, as the platform spells it. Each value MUST be a table with `type`, from the system's type set ([Column types](#column-types)), and MAY set `description`. Any other key MUST fail validation.
- `columns` on a system with no type set MUST fail validation.
- Columns on a name with `*` apply to every dataset the name matches.

### Query checks

These requirements apply to every query check an implementation runs offline (`validate`, `validate query`, `lint`, the language server, the MCP server). Each MUST read the same `visibility.toml`, and an editor MUST re-read it when it changes.

- **What is declared.** `sentinel`, `microsoft_defender`: each `name` is a declared KQL table (or workspace function). `splunk`: a declared sourcetype. `elastic`: a declared index pattern or data stream. Other systems declare nothing. Splunk indexes and macros and Elastic data views are not declarable.
- **Opt-in.** Checking is opt-in per system: a system with at least one log source is checked against its names; a system with none MUST be checked as if nothing were declared.
- **Matching.** A name matches exactly, or as a glob where `*` matches any run of characters. KQL and Elastic names are case-sensitive; Splunk names are not.
- **KQL source names.** Every name a KQL query reads from (a pipeline's first source, a `union` leg, a `join` or `lookup` right side) that is not a `let` binding, a query parameter, a parameter of a function definition around it, or a function the engine knows MUST be resolved as below. A scalar parameter is one of these inside a set (`X in (names)`), where a table may stand too. Under opt-in, a name is checked whatever its case. Without opt-in, a name that starts with a lowercase letter is checked only when it ends in `_CL`.

| The name is | Opted in | Report |
|---|---|---|
| declared | yes | nothing |
| known to the implementation's catalog, not declared | yes | `kql_table_not_declared`, warning |
| known to the implementation's catalog | no | nothing |
| unknown to the catalog, not declared, and a catalog table's or ASIM parser's name in another ASCII case (KQL names are case-sensitive), whatever its first letter and under every KQL profile | either | `kql_table_misspelt`, error, suggesting that name |
| unknown to the catalog, not declared, under the `sentinel` profile, not ending in `_CL`, and a near miss of a declared or catalog table whose name is letters, digits and `_` and starts with no digit (`[A-Za-z_][A-Za-z0-9_]*`): equal to it once ASCII case, `_`, `-` and whitespace are ignored, or within one edit, or two edits when the name is eight characters or longer | yes | `kql_table_misspelt`, error, suggesting the nearest such table, a declared table before a catalog one |
| the same near miss | no | `kql_table_misspelt`, warning, with the same suggestion: a function the workspace saved can have such a name (`ADOAuditLogs`, near the table `AEWAuditLogs`), and nothing says that it did not |
| any other name unknown to the catalog, not declared | either | `kql_unknown_table`, at the platform profile's severity: warning under `sentinel`, error under `microsoft_defender` |

- **Splunk and Elastic.** Under opt-in, a sourcetype that is not declared is `spl_dataset_not_declared`, and an index pattern that is not declared is `elastic_dataset_not_declared`, both warnings. Neither has an unknown-dataset error.
- **Declared columns, KQL.** An implementation MUST check column references against declared columns as it does for a documented table of its catalog: a near miss is `kql_unknown_column`, and an operator the declared type does not support is `kql_type_mismatch`. Hover MUST show a declared column's type and description; completion MUST offer the declared columns. On a table the catalog also knows, declared columns extend the catalog's, and a declared column with a catalog column's name replaces its type and description. A declared table without `columns` is known by name only.
- **Declared columns, Elastic.** Declared columns are fields the index pattern maps: an implementation MUST NOT report `ecs_unknown_field` for them and MUST use their declared type for `ecs_type_mismatch`.
- **Declared columns, Splunk.** Offered in hover and completion where the implementation has them; not checked.
- **Quick fix.** A fix that declares an undeclared name MUST append a new log source with `name` set to it, the system, and an empty `description` for the author to fill. It MUST NOT edit another log source.

### Signal references

- A signal's `data.logsources` entry, or a requirement's on [`objective::2.0`](objects/objective-2.0.md), MUST name a log source of the workspace: `<name>`, `<system>::<name>`, or `<system>::<tenant>::<name>`. A bare name that two systems declare refers to both.

## Definition

### `[[logsources]]`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | The dataset: the KQL table for `sentinel` and `microsoft_defender`, the sourcetype for `splunk`, the index pattern or data stream for `elastic`; for other systems, a name. `*` matches any run of characters. Unique per `system`. Signals reference it. |
| `description` | string | yes | What the log source records. |
| `system` | string | yes | Platform identifier ([platforms/index.md](platforms/index.md)). |
| `tenants` | list[string] | no | Tenants of `system` that hold the logs. |
| `assets` | list[string] | no | Names of the `[[assets]]` that produce the logs. |
| `references` | list[string] | no | Reference links. |
| `columns` | table | no | The dataset's columns, keyed by column name as-is. |

### `[logsources.columns]` values

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | yes | Column type, from the system's type set. |
| `description` | string | no | What the column holds. |

### Column types

| `system` | Types |
|----------|-------|
| `sentinel`, `microsoft_defender` | KQL scalar types: `bool`, `datetime`, `decimal`, `dynamic`, `guid`, `int`, `long`, `real`, `string`, `timespan` |
| `splunk` | `string`, `number`, `boolean` |
| `elastic` | Elasticsearch field types: `binary`, `boolean`, `byte`, `constant_keyword`, `date`, `date_nanos`, `double`, `flattened`, `float`, `geo_point`, `half_float`, `integer`, `ip`, `keyword`, `long`, `match_only_text`, `nested`, `object`, `scaled_float`, `short`, `text`, `unsigned_long`, `version`, `wildcard` |
| any other | none: `columns` is not allowed |

**Carbon Black Cloud has no dataset and no column types.** A log source MAY have `system = "carbon_black_cloud"`, so that a signal can name it, but it declares nothing to the query checks and takes no `columns`. A process search reads one store whose [fields](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-fields/) the vendor defines: a query names no table, index or sourcetype, and a workspace has no fields of its own to declare. An implementation knows those fields from its own catalog and reports only a near miss ([`cbc_unknown_field`](platforms/carbon-black-cloud-1.0.md#query-language)), so a declaration would silence nothing and add no check. A field missing from the catalog is a correction to the catalog, for every workspace.

### `[[assets]]`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Asset name, referenced by log sources and detectors. |
| `description` | string | yes | What the asset is. |
| `criticality` | string | yes | Criticality vocabulary value. |
| `surface` | list[string] | no | Threat surface vocabulary values the asset exposes. |
| `custom_details` | table | no | Free-form keys with string, boolean or number values. |

### `[[detectors]]`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Detector name. |
| `description` | string | yes | What the detector covers. |
| `assets` | list[string] | no | Names of the assets the detector monitors. |
| `references` | list[string] | no | Reference links. |

A log source or detector that names an asset `[[assets]]` does not declare MUST be reported.

## Relationships

- [configuration.md](configuration.md): `visibility.toml` is a configuration file; package defaults and workspace overrides merge as described there. Arrays replace.
- [workspace.md](workspace.md): `visibility.1.0.schema.json` is the generated schema for this file.
- [objective-1.0.md](objects/objective-1.0.md), [objective-1.1.md](objects/objective-1.1.md): `signals[].data.logsources` names log sources. [objective-2.0.md](objects/objective-2.0.md): `requirements[].data.logsources` does.
- [platforms/index.md](platforms/index.md): platform identifiers for `system`.

## Defaults & overrides

The package default declares no log source. A workspace that declares none for a system is checked exactly as before this spec's query-check requirements: no `*_not_declared` warning is raised for that system.

## Examples

```toml
[[assets]]
name = "Contoso identity provider"
description = "Production identity provider"
criticality = "High"

[[logsources]]
name = "Contoso_Audit_CL"
description = "Administrative audit events from the Contoso connector"
system = "sentinel"
tenants = ["Production"]
assets = ["Contoso identity provider"]

[logsources.columns]
TimeGenerated = { type = "datetime" }
Actor_s = { type = "string", description = "UPN of the account that made the change" }
ResultCode_d = { type = "real" }

[[logsources]]
name = "WinEventLog:Security"          # splunk: name is the sourcetype
description = "Domain controller security log"
system = "splunk"

[logsources.columns]
EventCode = { type = "number" }

[[logsources]]
name = "logs-endpoint.events.*"        # elastic: name is the index pattern
description = "Endpoint telemetry"
system = "elastic"

[logsources.columns]
"process.name" = { type = "keyword" }
```

A signal names them:

```yaml
data:
  availability: Complete
  requirements: Contoso connector enabled
  logsources:
    - Contoso_Audit_CL
    - splunk::WinEventLog:Security
```

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.4 | 2026-12-25 | [Query checks](#query-checks): a near miss of a table is a `kql_table_misspelt` warning while the workspace declares no log source for the system, and an error only once it does. The error rejected queries of Microsoft's own Sentinel solutions that read a function saved beside them (opentide#5200). A table's name in another case is stated on its own, still an error. A function's scalar parameter in a set is not a source. `schema_id` stays `visibility::1.0`. |
| 1.0 | 2026-11-03 | First normative spec ([RFC 0013](../rfcs/0013-visibility-logsource-is-a-dataset.md), [#63](https://github.com/opentidehq/specifications/issues/63)). A log source's `name` is its dataset; optional `columns` keyed by column name; query-check semantics. The opentide 0.20.0 plural keys and `ecs` fail validation. `schema_id` stays `visibility::1.0`. Corrected before any implementation released the 2026-11-02 draft of this spec (singular dataset keys, `[[logsources.columns]]`). |
| 1.2 | 2026-11-25 | The Defender KQL system is `microsoft_defender`, the platform that replaces the removed `defender_for_endpoint` ([RFC 0021](../rfcs/0021-defender-graph-beta-detection-rules.md)). `schema_id` stays `visibility::1.0`. |
| 1.3 | 2026-12-23 | [Column types](#column-types) records the decision on `carbon_black_cloud`: no dataset and no column types, because the vendor defines the whole process search schema ([specifications#70](https://github.com/opentidehq/specifications/issues/70)). No behaviour change: `columns` on it already fails. `schema_id` stays `visibility::1.0`. |
| 1.1 | 2026-11-23 | [Query checks](#query-checks): under `sentinel`, an unknown, undeclared KQL name that is a near miss of a declared or catalog table (one edit, two for names of eight characters or more; not `_CL`) is the error `kql_table_misspelt` with the table to use, where it was the `kql_unknown_table` warning (opentide#1818). `schema_id` stays `visibility::1.0`. |
