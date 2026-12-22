---
spec: platform-crowdstrike
version: "1.5"
schema_id: platform::crowdstrike::1.0
status: normative
supersedes: null
---

# CrowdStrike Falcon (`platform::crowdstrike::1.0`)

## Summary

`configurations.crowdstrike` is a CrowdStrike Falcon correlation rule. The detection text is the correlation filter. There is no query validator: `opentide validate query --platform crowdstrike` reports unsupported. CrowdStrike assigns the remote rule id; opentide stores it per tenant in [deployment state](../deployment-state.md). Deploy writes the rule's `metadata.uuid` into the Falcon description as an opentide marker, so a rule with no binding is found on the tenant before a create ([Pull-request staging](#pull-request-staging)).

Shared fields are defined in [platforms](index.md#shared-platform-block). `contributors` on this block are joined into the update comment. When the list is empty, deploy uses `metadata.author`.

## Requirements

- Static validation MUST require `details`, `schedule`, and a non-blank `query`.
- `details.trigger` and `details.outcome` MUST be present for validation. They are unconstrained strings at validation time.
- `schedule.frequency` and `schedule.lookback` MUST be present for validation.
- Deploy MUST reject `outcome` unless, after lowercasing, it is `detection` or `incident`.
- Deploy MUST reject `trigger` unless, after lowercasing, it is `verbose` or `summary`.
- Deploy MUST reject `severity` unless it is `Informational`, `Low`, `Medium`, `High`, or `Critical`.
- The block MUST NOT contain `rule_id_bundle`, `rule_id`, or `rule_id::<tenant>`. Each fails `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- `schedule.start` and `schedule.end` MAY be omitted. When set, they SHOULD be UTC timestamps `YYYY-MM-DDTHH:MM:SSZ`. An unquoted YAML timestamp MUST be rewritten to that form before it is sent.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `details` | [CrowdstrikeDetails](#details-crowdstrikedetails) | yes | — | Correlation outcome, trigger mode, and alert metadata. |
| `schedule` | [CrowdstrikeSchedule](#schedule-crowdstrikeschedule) | yes | — | How often the correlation search runs and how far it looks back. |
| `query` | string | yes | — | Correlation filter. Multiline. Sent as the rule `filter`. |

### `details` (CrowdstrikeDetails)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `trigger` | string | yes | `verbose` or `summary`, any case. Deploy lowercases the value. |
| `outcome` | string | yes | `detection` or `incident`, any case. Deploy lowercases the value. |
| `name` | string | optional | Falcon rule name. Deploy uses the Tide rule `name` when omitted. |
| `description` | string | optional | Falcon description. Deploy uses the Tide rule `description` when omitted, and appends the [opentide marker line](#pull-request-staging). |
| `severity` | string | optional | `Informational`, `Low`, `Medium`, `High`, or `Critical`. Deploy uses `response.alert_severity` when omitted. |
| `tactic` | string | optional | Falcon tactic. Sent as given; an update sends `""` when omitted (see [Deploy](#deploy)). |
| `technique` | string | optional | Falcon technique. Sent as given; an update sends `""` when omitted (see [Deploy](#deploy)). |

Severity is sent as an integer:

| Tide severity | Falcon severity |
|---------------|-----------------|
| `Informational` | 10 |
| `Low` | 30 |
| `Medium` | 50 |
| `High` | 70 |
| `Critical` | 90 |

### `schedule` (CrowdstrikeSchedule)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `frequency` | string | yes | Run interval. Deploy sends it as `@every <frequency>` (`@every 1h`). |
| `lookback` | string | yes | How far back each run searches. Sent as the search lookback. |
| `start` | string | optional | Do not run before this UTC time. |
| `end` | string | optional | Stop running at this UTC time. |

### Deploy

The customer id is the tenant `customer_id` with the segment after the first hyphen removed, lowercased.

| Block status strategy | CrowdStrike result |
|-----------------------|--------------------|
| `DISABLEMENT` | Update the bound remote rule with Falcon status `inactive`; without a binding, [look the rule up by its marker](#pull-request-staging): one rule found is disabled, none found reports `external_id_missing` and makes no write. |
| `DELETION` | `DELETE {api}/correlation-rules/entities/rules/v1?ids=<id>`; a `200` removes the binding. A `404` (Falcon's answer for a rule it does not hold, and a route's) or a `409` (a delete already running) is followed by the read of the rule the [drift read-back](#drift-read-back) makes: only a `2xx` that holds no item for the id (no `errors`, or only errors of `code` `404`) makes the rule `skipped`, already gone ([deployment](../deployment.md)), and removes the binding. A rule the read holds with `status` `deleting` is still held, since Falcon deletes in the background and that delete may fail: it is read again, after a pause, three reads in all, and is gone once a read holds no item for it; still `deleting` after the third read, it fails the rule (`the tenant still lists the rule (deleting) after 3 reads`). A read answered otherwise (a `404` included, whatever it names), or one that holds the rule in another status, fails the rule with the `DELETE`'s answer and keeps the binding. Without a binding, [look the rule up by its marker](#pull-request-staging): one rule found is deleted, none found reports `external_id_missing` and makes no write. |
| any other | Falcon status `active`. Update when a binding exists; otherwise look the rule up by its [marker](#pull-request-staging), then create it or adopt the one found, and record the returned or adopted id. |

The binding is the tenant's entry under `crowdstrike` in `.opentide/states/deployment/<uuid>.json`, the create-response id verbatim. A create is refused when the shard directory is gitignored. A run that cannot persist state records the id in the inflight id record or, failing that, only in the `external_id_recorded` log line ([Pull-request staging](#pull-request-staging)). The decision order and codes are in [deployment-state.md](../deployment-state.md#deploy-decisions).

The rule comment records the contributors and that opentide performed the update.

An update (`PATCH`) sends `tactic` and `technique` as `""` when the block leaves them out, so a value removed from the block is cleared on the tenant; Falcon keeps a field an update omits. A create leaves them out.

### Pull-request staging

A rule with no binding for the tenant is looked up on the tenant by its opentide marker before anything is written, in every run: local, production, and pull request. The lookup happens only when there is no binding, in the deployment shard or, in a run that cannot persist state, in the inflight id record ([deploy decisions](../deployment-state.md#deploy-decisions)). A rule that has a binding is never looked up. A pull request run therefore never creates a second copy of a rule it created earlier. Deploy MUST NOT match a rule by its name or by title similarity.

**Marker.** Deploy MUST write the rule's lowercase canonical `metadata.uuid` as the last line of the Falcon `description`, exactly `opentide: <uuid>` with one space after the colon, preceded by a line break when the description is not empty. The description is the block's `details.description`, else the Tide rule `description`. The Falcon rule body has no tag member, `name` is not unique per tenant, and `comment` is rewritten on every update, so the description is the field that carries the marker. Deploy MUST send the marker on every create and every update, so a rule adopted from an older deploy gains it on its next update.

This changes the `description` member of the create body and of the update body. [Drift](../drift.md) compares `description`, so a rule deployed before this version reads `drifted` on `description` until the next deploy rewrites it. No request golden under `fixtures/platforms/` carries a CrowdStrike body (`crowdstrike.yaml` is the block fixture and does not change). The synthetic bodies under `fixtures/drift/crowdstrike/` predate the marker and are replaced when opentide recompiles them.

**Listing call.** One listing per tenant per run, made on the first rule that needs a lookup on that tenant and cached for the run. Every marker on the tenant is read from it.

| Item | Value |
|------|-------|
| Method and path | `GET {api}/correlation-rules/queries/rules/v1` for the rule ids, page by page; then `GET {api}/correlation-rules/entities/rules/v1?ids=<id>&ids=<id>…` for each page's ids (at most 100), the two calls the connector already makes for its connection check and its read by id |
| Query | `limit=100` and `offset=<n>` on the ids query, with no `filter` and no `q` |
| Server-side filtering | None. Which rule members `filter` (FQL) and `q` match is not documented, and a wrong narrowing would hide a rule and cause a duplicate create, so the client reads every rule's description. The connector MAY add a filter only once it is verified against a tenant; the client-side match decides either way |
| Paging | `offset` advances by the number of ids read; the listing ends when `offset` reaches `meta.pagination.total`, never on a short page alone. Fewer ids read than `total` when a page comes back short or empty is a shortfall and fails the lookup (`crowdstrike_rule_lookup_failed`) |
| Page size and cap | 100 ids a page; a listing that needs more than 100 pages (10,000 rules) MUST fail the lookup (`crowdstrike_rule_lookup_failed`), never read as "none found". An entities answer that does not hold every id asked for fails it too |
| Requests per tenant | Two per page: the number of rules on the tenant divided by 100, rounded up and at least one, times two. `GET /correlation-rules/combined/rules/v1` would return whole rules in one request per page, but it is not used by the connector and its paging is not recorded, so deploy does not use it |

A rule matches when the last non-empty line of its `description`, trimmed, is exactly `opentide: <uuid>` for the rule's canonical uuid, in the lowercase deploy writes, with no case folding ([deployment-state.md](../deployment-state.md#adoption)). The comparison is made on the client and is exact: a description that merely contains the uuid, holds it on an earlier line, or holds it on a line with other text, is not a match. A candidate whose id is already bound to another rule uuid in a shard or an inflight record on this platform and tenant, or listed in any record's `displaced` or `duplicates`, is not a candidate.

**Outcomes** per rule and tenant:

| Lookup | Result | Code | Level |
|--------|--------|------|-------|
| none found | Create as before and record the returned id. | none | none |
| exactly one | Adopt: update it to the block (disable or delete it when the status is `DISABLEMENT` or `DELETION`) and record its `rule_id` verbatim, as a create does. | `crowdstrike_rule_adopted` (platform, tenant, id, rule uuid) | log record at WARNING; it does not set the warning flag and does not change the exit code |
| several | Fail the rule, name every id, write nothing. | `crowdstrike_rule_duplicated` | error |
| the lookup fails: a non-2xx answer after the connector's retries, an unreadable answer, or more than the page cap | Fail the rule, write nothing, never fall through to a create. | `crowdstrike_rule_lookup_failed` | error |
| `DISABLEMENT` or `DELETION`, none found | No HTTP write. | `external_id_missing` | warning |

The id recorded for an adopted rule is the listed rule's `rule_id`, not its version `id`. A recorded binding whose rule is gone from the tenant (the read before the update holds no rule), in every run and not only a pull request run, is treated as no binding: it is looked up by marker and then created or adopted, replacing the stale id (in a run that persists state the shard id is replaced), since the copy was removed by hand.

Deploy has no separate recovery for a create whose answer holds no rule id: that create fails the rule, and the next run finds the rule Falcon may have written by its marker instead of creating a second one. It shares this listing and these codes.

**Inflight id record.** A pull or merge request run records the binding in `.opentide/inflight/deployment/<uuid>.json` under `platforms.crowdstrike.<tenant>`: the Falcon `rule_id`, verbatim, with the change listed in `changes`. `opentide deploy retire-staging` removes the closed change (closed unmerged, or merged into a non-default base) from every list that names it, and never writes a shard. A binding whose list becomes empty (no open or merged change holds it) is deleted on the tenant after the ownership check and the release guard below, and then removed. The ownership check comes first: no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and deploy reads the rule (`GET {api}/correlation-rules/entities/rules/v1?ids=<id>`) and deletes it only when the last non-empty line of its `description` is this rule's marker; a rule the read does not find counts as deleted. The delete is `DELETE {api}/correlation-rules/entities/rules/v1?ids=<id>` with the staging tenant's credentials. A `404` or `409` is read back as in the `DELETION` row of [Deploy](#deploy); a confirmed absence counts as done, and the binding is removed only then. The release guard: on a tenant that accepts `RELEASE`, retire never deletes a rule that the fetched default-branch tip holds and that targets this platform and tenant (read from the tip, never the pull request's merge ref), because production owns it. A binding that fails the ownership check or the release guard is removed from this record, the rule is left on the tenant, and `staging_retired` is logged as left; this is not `staging_retire_failed`, which is only for a delete the vendor refused or an answer that cannot be read. Unmerged content left on a tenant that accepts both strategies is overwritten at that rule's next production deploy, as on any such tenant today. A binding that still lists a merged change is kept. The scheduled run is a sweep over every record: it also retires a PREVIEW-only tenant's binding that no open or merged change holds or whose rule the tip no longer targets at that platform or tenant, and it covers a stacked pull request merged into another base, which the GitHub `closed` trigger does not fire for. Retire never writes a shard. `staging_cleanup` deletes the record's `displaced` and `duplicates` entries on the tenant with the same `DELETE` and the same ownership check; for a `displaced` entry the shard proved ownership, so the marker requirement is skipped. The release guard applies to the rule a `changes` list holds, not to `displaced` or `duplicates` entries, which production no longer deploys.

**Not verified.** No CrowdStrike document or recording of the ids query's paging was reachable. These are unchecked: the page size limit, whether `offset` is an index or a page number, whether the total is named `meta.pagination.total` as this spec reads it, whether `offset` reaching it is reliable as the end marker, the answer when the offset passes the end, whether the entities answer returns `description` in full, how many ids one entities request takes, and whether a rule in a `deleting` state is listed. The `filter` and `q` parameters exist on the listings ([gofalcon](https://github.com/CrowdStrike/gofalcon/blob/main/falcon/client/correlation_rules/combined_rules_get_v1_parameters.go), 2026-12-21), but the members they match are not documented there, which is why deploy uses neither. The `rule_id` and `id` distinction is read from CrowdStrike's Terraform provider, not from a recording. Whether Falcon keeps a trailing description line unchanged is not recorded.

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET {api}/correlation-rules/entities/rules/v1?ids=<remote id>`, one id per call.
- **Answer.** The envelope `{meta, resources: [rule], errors: []}`. The rule is the `resources` item whose `id` or `rule_id` is the bound id: Falcon's `id` names the rule's version, which every `PATCH` changes, while `rule_id` stays ([CrowdStrike's Terraform provider](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/internal/correlation_rules/correlation_rule_resource.go), 2026-12-17).
- **Not found.** An id absent from `resources` with `errors` empty or holding only errors of `code` `404` (Falcon's read of a deleted rule answers `200` with a `404` error, [the same source](https://github.com/CrowdStrike/terraform-provider-crowdstrike/blob/main/internal/correlation_rules/correlation_rule_resource.go)), or a `404` naming the id, is `missing`. Any other `404` is `not_reached`. An absent id beside an error of another code is `unreadable`.
- **Disablement.** A rule that is absent is `missing`, even when expected disabled. Removed `start` and `end` stay on the tenant ([opentide#3580](https://github.com/opentidehq/opentide/issues/3580)) and read `drifted`.
- **Unverified.** The not-found signal; the limit on ids; the members Falcon writes beyond those named.

The fixtures of this read-back are synthetic: no recorded CrowdStrike answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, no query validation, external ids
- [deployment-state.md](../deployment-state.md) — where the Falcon rule id is stored
- [rule-1.0.md](../objects/rule-1.0.md) — parent object
- [validation.md](../validation.md) — `supported: false` for query validation

## Defaults & overrides

| Field | Default |
|-------|---------|
| Name and description | Tide rule `name` and `description`; the description ends with the `opentide: <uuid>` marker line |
| Severity | `response.alert_severity` |
| Comment authors | `contributors`, else `metadata.author` |
| Schedule definition | `@every` plus `frequency` |

## Examples

```yaml
configurations:
  crowdstrike:
    enabled: true
    schema: platform::crowdstrike::1.0
    status: STAGING
    query: |
      event_simpleName=ProcessRollup2 FileName=cmd.exe
    details:
      trigger: summary
      outcome: detection
      severity: High
      tactic: Execution
      technique: T1059
    schedule:
      frequency: 1h
      lookback: 2h
      start: "2026-04-15T19:00:00Z"
```

Fixture: [fixtures/platforms/crowdstrike.yaml](../../fixtures/platforms/crowdstrike.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract from the CrowdStrike configuration model and deployer. |
| 1.1 | 2026-10-16 | `rule_id_bundle` and the `rule_id::<tenant>` alias are removed and fail `external_id_in_rule`. Deploy reads and writes the Falcon rule id in [deployment state](../deployment-state.md). `DISABLEMENT` updates the bound rule as `inactive` and every other deployed strategy sends `active`, matching [deployment.md](../deployment.md); the note recording the reversed mapping is removed. `DISABLEMENT` and `DELETION` without a binding report `external_id_missing` ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Schema id unchanged. |
| 1.2 | 2026-12-13 | An update sends `tactic` and `technique` as `""` when the block leaves them out, so the tenant's values are cleared; a create still leaves them out ([opentide#3576](https://github.com/opentidehq/opentide/issues/3576), [RFC 0024](../../rfcs/0024-drift-detection.md) §11.2). Schema id unchanged. |
| 1.3 | 2026-12-13 | Drift read-back: the endpoint (one id per call), the envelope, the not-found signal, absent is `missing` even when expected disabled, removed `start` and `end` read `drifted` ([drift](../drift.md) 1.4). Unverified: the not-found signal, the id limit, members Falcon writes. Fixtures synthetic. Schema id unchanged. |
| 1.4 | 2026-12-17 | `DELETION`: a `DELETE` answered `404` or `409` is read back (`GET ?ids=`); only a `2xx` that does not hold the rule is `skipped`, already gone, and removes the binding; a rule held `deleting` is read again, three reads at most, as CrowdStrike's Terraform provider waits while a rule is `deleting`; any other read, or a rule still `deleting` after the third, fails the rule and keeps the binding ([opentide#3849](https://github.com/opentidehq/opentide/issues/3849)). Drift: the rule is the item whose `id` or `rule_id` is the bound id, and a `200` whose only errors have `code` `404` is `missing`, as CrowdStrike's Terraform provider reads both. Unverified: the `DELETE`'s answer for an absent id, from that provider and not a recording. Schema id unchanged. |
| 1.5 | 2026-12-21 | Pull-request staging: deploy writes `opentide: <uuid>` as the last line of the description and looks a rule with no binding up on the tenant by it (one listing per tenant per run, the ids query then the entities read, two requests per 100 rules, cached, exact client-side match, the 100-page cap failing the lookup), then adopts or creates; codes `crowdstrike_rule_adopted`, `crowdstrike_rule_duplicated`, `crowdstrike_rule_lookup_failed`; a pull request run records the binding in the inflight id record and `retire-staging` removes the closed change and deletes the rule when its list empties. Matching is exact case on the last non-empty description line, excluding ids bound to another rule uuid; the listing ends on `meta.pagination.total` and a shortfall is `crowdstrike_rule_lookup_failed`; a binding answering not found is re-looked-up in every run ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)). Second and third review rounds: `retire-staging` never writes a shard and deletes a binding whose list empties (no open or merged change holds it) after an ownership check (no shard, and no OTHER record's binding or `displaced`/`duplicates` entry, binds the id, and the rule read back carries this rule's marker; not found counts as deleted) and, on a tenant that accepts `RELEASE`, a release guard (it never deletes a rule the fetched default-branch tip holds that targets this platform and tenant); a binding that fails either check is removed and the rule left, logged `staging_retired` as left, and `staging_retire_failed` is only for a refused delete or an unreadable answer; a binding that still lists a merged change is kept; `staging_cleanup` deletes `displaced` and `duplicates` entries the same way (for `displaced` the marker requirement is skipped, the shard having proved ownership); lookups exclude ids listed in any record's `displaced` or `duplicates`. Unverified: the ids query's paging and the members `filter` and `q` match. Schema id unchanged. |
