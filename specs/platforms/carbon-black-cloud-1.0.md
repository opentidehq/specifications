---
spec: platform-carbon-black-cloud
version: "1.3"
schema_id: platform::carbon_black_cloud::1.0
status: normative
supersedes: null
---

# VMware Carbon Black Cloud (`platform::carbon_black_cloud::1.0`)

## Summary

`configurations.carbon_black_cloud` is a Carbon Black Cloud Enterprise EDR watchlist report. The detection text is a Lucene query stored as an IOC. Query validation is supported. The IOC id is the Tide rule's `metadata.uuid`. The report is matched by title inside a watchlist that must already exist on the console.

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Static validation MUST require a non-blank `query`.
- `organizations`, `watchlist`, `report`, and `tags` MAY be omitted and still validate.
- Registry load MUST accept `organization` as an alias of `organizations`.
- Deploy MUST collapse newlines in `query` to spaces.
- Deploy MUST refuse to create a report on a watchlist that does not already exist.
- Legacy external-id keys are invalid. `rule_id_bundle`, `rule_id`, and `rule_id::<tenant>` fail `external_id_in_rule`. Migration removes them as `external_id_unused`; the IOC remains addressed by `metadata.uuid` and the report by title.
- Severity MUST be taken from `response.alert_severity`. The block has no severity field.

## Definition

### Block (CarbonBlackConfig)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | Lucene query. Multiline in YAML. Deploy joins lines with spaces. |
| `organizations` | list[string] | optional | null | Accepted. The current deployer targets the tenant the run selects and does not filter on this list. |
| `watchlist` | string | optional | null | Watchlist name. Deploy uses the tenant watchlist when omitted. The watchlist must already exist. |
| `report` | string | optional | null | Report title. Deploy uses the Tide rule `name` when omitted. |
| `tags` | list[string] | optional | null | Extra report tags, appended after the tags opentide always writes. |

### Report tags and severity

Deploy always tags the report with:

1. The block `status`, stringified. An omitted `status` is the string `None`.
2. When the rule has `detection_model`: that UUID (an objective, or a signal under one), then the ATT&CK technique ids resolved from it.
3. `tags` from this block.

Severity is the Carbon Black report score for `response.alert_severity`:

| `response.alert_severity` | Report severity |
|---------------------------|-----------------|
| `Informational` | 1 |
| `Low` | 3 |
| `Medium` | 6 |
| `High` | 8 |
| `Critical` | 10 |

When `response` is missing, deploy uses `Low` (score 3). An unmapped severity fails deploy.

### Deploy

The report description is the Tide rule `description`.

| Block status strategy | Carbon Black result |
|-----------------------|---------------------|
| `DISABLEMENT` or `DELETION` | The report is deleted when its title is the rule `name`. When the report title is a shared report (`report` names something else) the IOC is removed, and the report is deleted only if that IOC was the last one. |
| any other | IOC upserted. A missing report is created and attached to the watchlist. An existing report whose title is the Tide rule `name` is updated, and its severity is replaced whenever the mapped score differs. A shared report (the `report` title is not the rule `name`) is updated too, but its severity rises only when the new score is higher. |

`metadata.uuid` is the IOC id, so a later deploy replaces that IOC instead of adding a second one.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET /threathunter/watchlistmgr/v3/orgs/{org_key}/watchlists`, the watchlist by name (the last match), then `GET .../reports/{id}` for each of its `report_ids`. The rule is the report whose `title` is the rule's report name; its IOC is the `iocs_v2` entry whose `id` is the rule's uuid.
- **Expected body.** Drift compares against the compiler's deploy body, not the dry run's writes.
- **Not found.** There is no per-rule signal: absent means no report of that title, or no watchlist. A `404` on the watchlist listing is `not_reached`; a `404` on a listed report is `unreadable`; `401` and `403` are `not_reached`.
- **Shapes.** Listing: `{results: [{id, name, report_ids}]}`. Report: `{id, title, description, severity, tags, timestamp, iocs_v2: [{id, match_type, values, field, link}], link, visibility}`.
- **Disablement.** The disable deletes, so a rule expected disabled is in sync only when absent.
- **Shared reports.** Rules that share a report overwrite its description, so they can never all be in sync ([opentide#3619](https://github.com/opentidehq/opentide/issues/3619), a [deploy defect](../drift.md#deploy-defects)).
- **Unverified.** The shapes beyond the deploy code; the members a real tenant adds; the report `404` body; `429`; the number forms of `severity` and `timestamp`.

The fixtures of this read-back are synthetic: no recorded Carbon Black Cloud answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, external ids
- [deployment-state.md](../deployment-state.md) — `external_id_unused` in migration; Carbon Black Cloud has no shard entry
- [rule-1.0.md](../objects/rule-1.0.md) — `response.alert_severity`, `detection_model`
- [validation.md](../validation.md) — Lucene query validation
- [configuration.md](../configuration.md) — tenant `watchlist`

## Defaults & overrides

| Field | Default |
|-------|---------|
| `watchlist` | tenant setup `watchlist` |
| `report` | Tide rule `name` |
| Severity | `response.alert_severity`, else `Low` |
| IOC id | `metadata.uuid` |

## Examples

```yaml
configurations:
  carbon_black_cloud:
    enabled: true
    schema: platform::carbon_black_cloud::1.0
    status: STAGING
    query: process_name:cmd.exe
    watchlist: opentide
    report: Suspicious command processor
    tags:
      - windows
      - execution
```

Fixture: [fixtures/platforms/carbon-black-cloud.yaml](../../fixtures/platforms/carbon-black-cloud.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract from the Carbon Black configuration model, loader, and deployer. |
| 1.1 | 2026-10-16 | `rule_id_bundle` is removed. Legacy external-id keys fail `external_id_in_rule`, and migration removes them as `external_id_unused` ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Identity stays `metadata.uuid` for the IOC and the title for the report. Schema id unchanged. |
| 1.2 | 2026-12-04 | The block table names its model (`CarbonBlackConfig`), so opentide's field descriptions are checked against it. `organizations` has no `organization` alias: opentide refuses that key as an unknown field. Schema id unchanged. |
| 1.3 | 2026-12-13 | Drift read-back: the watchlist, report and IOC reads, the compiler's deploy body as the expectation, the not-found signal (none per rule), the shapes, and the disablement expectation (a disable deletes). Rules sharing a report are an open deploy defect ([drift](../drift.md) 1.4). Unverified: shapes beyond the deploy code, members a real tenant adds, the report `404` body, `429`, number forms. Fixtures synthetic. Schema id unchanged. |
