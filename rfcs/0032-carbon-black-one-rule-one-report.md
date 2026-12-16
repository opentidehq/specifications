# RFC 0032: Carbon Black Cloud, one rule, one report

- **RFC:** 0032
- **Title:** Carbon Black Cloud 1.4: each rule is its own watchlist report, holding its IOC alone; the block's `report` key is removed
- **Type:** platform
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-16
- **Accepted:** 2026-12-16 (the maintainers' decision of 13 December on [opentide#3619](https://github.com/opentidehq/opentide/issues/3619)). The normative text is [specs/platforms/carbon-black-cloud-1.0.md](../specs/platforms/carbon-black-cloud-1.0.md) 1.4 and [specs/drift.md](../specs/drift.md) 1.12.
- **Issue:** [opentide#3619](https://github.com/opentidehq/opentide/issues/3619), with [opentide#3682](https://github.com/opentidehq/opentide/issues/3682) (a report the watchlist refuses is orphaned)
- **Implementation:** opentidehq/opentide, branch `fix/carbon-black-one-rule-one-report` (closes #3619), stacked on [opentide#3887](https://github.com/opentidehq/opentide/pull/3887) (closes #3682); the opentidehq/skills companion for the removed key.

## Summary

Through 1.3 a Carbon Black Cloud block could name, with `report`, a watchlist report that other rules used too. Such a report held several rules' IOCs, merged their tags, kept the highest severity, and took the description of whichever rule deployed last, so rules sharing a report could never all be in sync. From 1.4 opentide's model is one rule, one report, one IOC: the report is titled with the rule's `name` and holds the rule's IOC alone. The `report` key is removed. A block that still sets it fails validation with its own code, and migration removes it. Two rules that would land on one report fail validation. A deploy takes the rule's IOC out of any report shared before 1.4, and deletes a report it leaves empty.

## Motivation

- **A shared report has no single owner.** `description` is a scalar: two rules writing it each overwrite the other, and `opentide drift` reports one of them `drifted` every night ([drift](../specs/drift.md#deploy-defects), "Deploy defects"). Tags were merged and severity could only rise, so neither a removed tag nor a lowered severity ever reached the tenant.
- **A retirement edited someone else's report.** Disabling one rule removed its IOC from a report another rule owned, and drift could not say which rule a difference in that report belonged to.
- **Nothing needs the sharing.** A watchlist groups reports already; one report per rule gives each rule its own alert title and severity in the console.

The decision (opentide#3619, 13 December) was to stop sharing rather than choose which description a shared report holds.

## Research

- **Carbon Black Cloud watchlist manager v3** (Broadcom developer documentation, *Watchlist API*, read 2026-12-16): a report is `{id, title, description, severity, tags, timestamp, iocs_v2, link, visibility}`; `POST /threathunter/watchlistmgr/v3/orgs/{org_key}/reports` creates one and answers its `id`; `PUT .../reports/{id}` replaces it whole; `DELETE .../reports/{id}` deletes it; a watchlist lists its reports in `report_ids`, replaced whole by `PUT .../watchlists/{id}`. A report's title need not be unique.
- **The deploy as opentide implements it** (`crates/opentide-connectors/src/carbon_black.rs`, opentide 1.3): the deploy reaches reports only through a watchlist's `report_ids`, reads each, and takes the last whose `title` matches. No listing of an organisation's reports is used, so a report no watchlist lists is invisible to the next deploy (opentide#3682).
- **No live tenant** was used. The cassettes are recorded against a stand-in tenant (`tests/cassettes/carbon_black/tenant.py`), and the drift fixtures are synthetic, as in 1.3.

## Detailed design

### 1. Affected specs

- [specs/platforms/carbon-black-cloud-1.0.md](../specs/platforms/carbon-black-cloud-1.0.md) 1.3 → 1.4: `report` removed from the block table, the Defaults table and the example; Requirements; a Constraints section with the two codes; the Deploy table without the shared-report rows; "Reports shared before 1.4"; the watchlist-refusal clean-up; Drift read-back without the "Shared reports" note, with "One IOC" and "The rule's IOC in another report".
- [specs/drift.md](../specs/drift.md) 1.11 → 1.12: the Carbon Black Cloud deploy defect is fixed.
- `SPECS.md`, `CHANGELOG.md`.

**Schema id.** Unchanged (`platform::carbon_black_cloud::1.0`), as in 1.1 when `rule_id_bundle` was removed the same way: the key fails validation with its own code, and migration removes it. A new schema id would keep a 1.0 block with `report` valid ([versioning](../specs/versioning.md): the previous revision stays valid), which is the shared report this RFC ends; a block's `schema` is optional and validation does not require it ([platforms](../specs/platforms/index.md)), so a second revision could not be told apart from the first by most files anyway.

### 2. Complete block

Equal to [fixtures/platforms/carbon-black-cloud.yaml](../fixtures/platforms/carbon-black-cloud.yaml):

```yaml
configurations:
  carbon_black_cloud:
    enabled: true
    schema: platform::carbon_black_cloud::1.0
    status: STAGING
    query: process_name:cmd.exe
    watchlist: opentide
    tags:
      - windows
      - execution
```

`organizations` is accepted too and, as before, does not filter.

### 3. Minimal block

```yaml
configurations:
  carbon_black_cloud:
    status: STAGING
    query: process_name:cmd.exe
```

The watchlist is then the tenant's `setup.watchlist`.

### 4. Block fields

| Key | Type | Required | Default | Allowed values | Vendor property | Notes |
|-----|------|----------|---------|----------------|-----------------|-------|
| `query` | string | yes | — | non-blank Lucene | `iocs_v2[0].values[0]` | Newlines become spaces. |
| `organizations` | list[string] | optional | null | any | — | Accepted; not a filter. |
| `watchlist` | string | optional | tenant `setup.watchlist` | an existing watchlist's name | the watchlist whose `report_ids` lists the report | Never created. |
| `tags` | list[string] | optional | null | any | `tags` | After the tags opentide always writes. |
| `report` | — | removed | — | — | — | 1.4: fails `carbon_black_report_removed`. The title is the rule's `name`. |

### 5. Validation

| Code | Trigger | Message | Failing example | Fixture |
|------|---------|---------|-----------------|---------|
| `carbon_black_report_removed` | The block sets `report` (any value) | `report` was removed from the Carbon Black Cloud block: each rule deploys as its own report, titled with its name | `report: Shared detections` | [fixtures/invalid/rule-carbon-black-report.yaml](../fixtures/invalid/rule-carbon-black-report.yaml) |
| `carbon_black_report_collision` | Two rules whose blocks have a non-blank `query`, the same trimmed `name`, and the same watchlist on a tenant both reach | Rules `<uuid>`, … also deploy to the Carbon Black Cloud report `<name>` in the watchlist `<watchlist>` | two rules named `Encoded PowerShell` in the watchlist `opentide` | a workspace check, held by opentide's tests |

Both are errors. The generic unknown-key error is not reported beside `carbon_black_report_removed`. A retiring block counts for the collision: a retirement deletes the report of its title.

### 6. Derived fields

| Report member | From |
|---------------|------|
| `title` | the rule's `name`, trimmed |
| `description` | the rule's `description`, trimmed |
| `iocs_v2` | `[{"id": metadata.uuid, "match_type": "query", "values": [query]}]`, exactly one |
| `tags` | the status, the detection model and its techniques, then the block's `tags` |
| `severity` | `response.alert_severity` mapped (Informational 1 … Critical 10), else 3 |
| `timestamp` | the deploy's time, in epoch seconds |

An update sends the held report back with these members replaced: no member is merged with what the tenant holds.

### 7. Request

The create of the complete block (`POST .../orgs/{org_key}/reports`), then the watchlist's `PUT` with the new id appended to `report_ids`:

```json
{"description":"Carbon Black Cloud Lucene watchlist report.","iocs_v2":[{"id":"00000000-0000-4000-8003-000000000019","match_type":"query","values":["process_name:cmd.exe"]}],"severity":8,"tags":["STAGING","windows","execution"],"timestamp":1793088000,"title":"Carbon Black Cloud platform block"}
```

An update is `PUT .../reports/{id}` of the held report with the derived members replaced; a retirement is `DELETE .../reports/{id}`.

### 8. Tenant setup

```toml
[[tenants]]
name = "prod"

[tenants.setup]
url = "https://defense.conferdeploy.net"
org_key = "ABCD1234"
token = "$CBC_TOKEN"   # API secret key/API ID
watchlist = "opentide"
```

Every call carries `X-Auth-Token`. Unchanged by this RFC.

### 9. Deploy lifecycle

Every deploy first reads the watchlists, then each report the watchlist lists. The rule's report is the last of the rule's title.

| Status | Rule's report absent | Rule's report present |
|--------|----------------------|-----------------------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` (deployed statuses) | created with the rule's IOC alone, then added to the watchlist; if the watchlist's `PUT` fails, the report is deleted again and the rule fails (its id named if that delete fails too) | replaced (one IOC, the rule's members), unless held as it would be sent |
| `DISABLEMENT`, `DELETION` | nothing (`skipped`) | deleted, whatever IOCs it holds (warning `report_deleted_with_rule`) |
| `INERT` | not deployed | not deployed |

Then, for every status that deploys or retires: each other report of the watchlist holding an IOC whose id is the rule's `metadata.uuid` has that IOC removed (`PUT`, warning `report_ioc_removed`), or is deleted when no IOC is left (`DELETE`, warning `report_auto_deleted`). This is the migration of reports shared before 1.4; it is idempotent, and a workspace that never shared a report never triggers it.

Retries are the connectors' standard policy: a connection never made is retried for any method; `GET`, `PUT` and `DELETE` are retried on 408, 429, 502, 503 and 504; the create's `POST` never after an answer. The plan and the dry run show the create's `POST` with the report's title as the rule's `name` (`--json` `writes[]`); the dry run cannot know what other reports hold, so the migration's writes appear only in a real deploy's warnings (`--json` `results[].warnings`).

### 10. Query validation

Unchanged: Lucene in its Carbon Black dialect offline, and `search_validation` with `--live`.

### 11. Fixtures

- `fixtures/platforms/carbon-black-cloud.yaml` without `report`.
- `fixtures/invalid/rule-carbon-black-report.yaml` (`carbon_black_report_removed`), in the fixture checker.
- `fixtures/drift/carbon_black_cloud/`: `compiled.json` without `report`; the shared-report cases and `compiled/shared-report.json` removed (a shared report no longer exists); foreign-IOC cases added (a rule's report that holds another IOC is `drifted`; a disabled rule's report that holds others still `lingering`). Synthetic, copied from opentide at a named commit.

### 12. Upgrade

1. Run `opentide migrate carbon-black-report --apply` (or delete `report:` from each Carbon Black block by hand), then `opentide validate`.
2. Rename any two rules `carbon_black_report_collision` names.
3. Deploy. Each rule creates its own report on its next deploy, and takes its IOC out of the report it shared; that report is deleted once its last IOC has left.

A rule that is never deployed again keeps its IOC in the shared report. Reports are found only through the watchlist, so a shared report in another watchlist than the rule's is not reached.

### Test plan

- opentide: the unit tests of the decision (`next_report`: one IOC, replaced members, a retirement that deletes); the deploy against the recorded cassette, its shared steps re-read as the migration (a stale report keeps its other IOC, an emptied one is deleted); the watchlist refusal (#3682); validation of both codes, with the field path and severity, and the language server's parity; `opentide migrate carbon-black-report` (dry run, `--apply`, comments and line endings kept, a re-parse check); the drift parity fixtures of section 11.
- This repository: `scripts/validate.py` and the fixture checker (`carbon_black_report_removed` on the invalid fixture), `scripts/test_rfc_platform_checklist.py` on this RFC.

## Drawbacks

- **Breaking.** A workspace that sets `report` stops validating until it is migrated.
- **More reports.** A watchlist that held one report for many rules holds one per rule after their next deploy.
- **Migration by deploy.** A shared report is cleaned only by the deploys of its rules.

## Alternatives

- **Keep sharing, with a neutral description** (the report's title, or the first rule's description). It fixes the drift loop for `description` but keeps merged tags, a severity that only rises, and retirements that edit another rule's report. Rejected by the decision of 13 December.
- **A new schema id** (`platform::carbon_black_cloud::1.1`) with 1.0 unchanged. 1.0 would stay valid with its shared reports; see section 1.
- **Find the shared report by listing every report of the organisation.** The deploy reaches reports only through watchlists; matching by title would also adopt a report someone made by hand.

## Unresolved questions

1. **Reports in other watchlists.** A rule moved to another watchlist leaves its IOC in the old one's reports. Position: out of scope; the deploy reads the rule's watchlist only, as before.
2. **Drift and the migration.** A rule whose IOC is still in another report is not `drifted` for it: that report is not the rule's (drift reads the rule's report). Position: accepted; the migration is a one-time write, reported as a deploy warning.

## References

- [opentide#3619](https://github.com/opentidehq/opentide/issues/3619): one rule, one report (the decision of 13 December).
- [opentide#3682](https://github.com/opentidehq/opentide/issues/3682): a report created, then refused its place in the watchlist, is orphaned.
- [RFC 0010](0010-deployment-external-ids.md): the precedent of a removed key with its own code and a migration, schema id unchanged.
- [RFC 0024](0024-drift-detection.md): drift and its deploy defects.
