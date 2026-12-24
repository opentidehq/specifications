---
spec: platform-carbon-black-cloud
version: "1.19"
schema_id: platform::carbon_black_cloud::1.0
status: normative
supersedes: null
---

# VMware Carbon Black Cloud (`platform::carbon_black_cloud::1.0`)

## Summary

`configurations.carbon_black_cloud` is a Carbon Black Cloud Enterprise EDR watchlist report. The detection text is a Lucene process search stored as an IOC ([Query language](#query-language)). Query validation is supported, offline and with `--live`. Each rule is its own report: the report's title is the Tide rule's `name`, and it holds exactly one IOC, whose id is the rule's `metadata.uuid` and whose value is the query. Reports are never shared between rules. The rule's report is found by its title and its IOC inside a watchlist that must already exist on the console.

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Static validation MUST require a non-blank `query`.
- `query`, and a `response.procedure.searches[]` query with `system: carbon_black_cloud`, MUST be Lucene as Carbon Black Cloud's process search reads it ([Query language](#query-language)). A syntax error fails static validation.
- `organizations`, `watchlist`, and `tags` MAY be omitted and still validate.
- The block has no `report` key (removed in 1.4). A block that sets one MUST fail validation with `carbon_black_report_removed`, an error at `configurations.carbon_black_cloud.report` whose message says the key was removed and that the report's title is the rule's `name`; a generic unknown-key error MUST NOT be reported for it as well. Migration removes the key (`opentide migrate carbon-black-report`).
- Validation MUST fail with `carbon_black_report_collision`, an error at `configurations.carbon_black_cloud` of each rule involved, when two rules would deploy to one report: their trimmed `name`s are equal and their watchlists (the block's, else the tenant's) are equal on a tenant both blocks reach. Every block with a non-blank `query` counts, whatever its status, because a retirement finds its report by the same title.
- Validation MUST fail with `carbon_black_tenant_watchlist_shared`, an error at `configurations.carbon_black_cloud`, when a block reaches two configured tenants of [one organization](#tenants-of-one-organization) and resolves to the same watchlist on both (the block's `watchlist`, else each tenant's `setup.watchlist`). Deploy MUST refuse the rule on both tenants with the same code, before any write.
- Registry load MUST accept `organization` as an alias of `organizations`.
- Deploy MUST collapse newlines in `query` to spaces.
- The report a deploy writes MUST be titled with the rule's trimmed `name` and MUST hold exactly one IOC: `{"id": <metadata.uuid>, "match_type": "query", "values": [<query>]}`. An update replaces the report's `iocs_v2`, `description`, `tags`, and `severity`; it never merges them with what the tenant holds.
- A report is the rule's only when it is titled with the rule's trimmed `name` and holds an IOC whose id is the rule's `metadata.uuid`, compared without case (opentide 0.28 and earlier wrote the uuid as the rule file spells it). Deploy MUST NOT write or delete a report that has the title without that IOC (see [Reports of the same title](#reports-of-the-same-title)).
- Deploy MUST take the rule's IOC out of every other report of the watchlist that holds it (see [Reports shared before 1.4](#reports-shared-before-14)).
- When the watchlist refuses a report the deploy just created, deploy MUST delete that report, best effort, and fail the rule. If the delete fails too, the failure MUST name the report's id.
- Deploy MUST refuse to create a report on a watchlist that does not already exist.
- Legacy external-id keys are invalid. `rule_id_bundle`, `rule_id`, and `rule_id::<tenant>` fail `external_id_in_rule`. Migration removes them as `external_id_unused`; the IOC remains addressed by `metadata.uuid` and the report by title.
- Severity MUST be taken from `response.alert_severity`. The block has no severity field.

## Definition

### Block (CarbonBlackConfig)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `query` | string | yes | — | Lucene process search ([Query language](#query-language)). Multiline in YAML. Deploy joins lines with spaces. |
| `organizations` | list[string] | optional | null | Accepted. The current deployer targets the tenant the run selects and does not filter on this list. |
| `watchlist` | string | optional | null | Watchlist name. Deploy uses the tenant watchlist when omitted. The watchlist must already exist. |
| `tags` | list[string] | optional | null | Extra report tags, appended after the tags opentide always writes. |

### Constraints

| Code | Constraint |
|------|------------|
| `carbon_black_report_removed` | The block has no `report` key. Through 1.3 it named the report; since 1.4 the report's title is the rule's `name`. Error. Migration removes the key. |
| `carbon_black_tenant_watchlist_shared` | Workspace check: a block that reaches two configured tenants of [one organization](#tenants-of-one-organization) resolves to the same watchlist on both (the block's `watchlist`, else the tenant's `setup.watchlist`). Two such tenants would write one report: a pull-request run on the staging tenant would overwrite production's report, and retiring its copy would delete it. Error, on the rule; the message names both tenants and the watchlist. Deploy refuses the rule on both tenants with the same code. |
| `carbon_black_report_collision` | Workspace check: no two rules deploy to one report, that is no two blocks with a non-blank `query` share a trimmed rule `name` and a watchlist (the block's `watchlist`, else the tenant's `setup.watchlist`) on a tenant both reach. Error, on each rule; the message names the other rules. |

| Code | `field_path` |
|------|--------------|
| `carbon_black_report_removed` | `report` |
| `carbon_black_report_collision` | the block |
| `carbon_black_tenant_watchlist_shared` | the block |

Paths are under `configurations.carbon_black_cloud`. Fixture: [fixtures/invalid/rule-carbon-black-report.yaml](../../fixtures/invalid/rule-carbon-black-report.yaml).

### Query language

One language serves the rule and the hunt: Lucene, over Carbon Black Cloud's process search fields. CrowdStrike and Exabeam have a rule profile and a search profile; Carbon Black Cloud has one, because its vendor runs both the same way. A query IOC is "equivalent to running searches on the Investigate page", and takes any search field documented as searchable ([Watchlist API](https://developer.carbonblack.com/reference/carbon-black-cloud/cb-threathunter/latest/watchlist-api/), 2026-12-23). The Processes Search API is documented as the place to try a query "before adding that query to a Watchlist" ([Processes Search API](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/), 2026-12-23).

| Text | Checked as |
|------|------------|
| `configurations.carbon_black_cloud.query` | Lucene, Carbon Black dialect |
| a `searches[]` query with `system: carbon_black_cloud` ([rule-1.1](../objects/rule-1.1.md)) | the same |
| a `.lucene` file with `--platform carbon_black_cloud` | the same. Without the platform, a `.lucene` file is read in Elastic's dialect |
| what `opentide query --platform carbon_black_cloud` runs | a process search job (`POST /api/investigate/v2/orgs/{org_key}/processes/search_jobs`) |

The analysis engine checks these texts with its Lucene grammar (language id `lucene`) in a Carbon Black dialect that the platform selects. Line breaks count as spaces, as deploy sends them. The fields are Carbon Black Cloud's [search fields](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-fields/) (`process_name`, `process_cmdline`, `netconn_domain`), never ECS.

The engine's `lucene_*` codes apply: `lucene_parse_error` (error) for a query that does not parse, `lucene_lowercase_operator` (warning) for `and`, `or` or `not` in lower case. The dialect changes or adds these. All are warnings, so none fails validation.

| Code | When |
|------|------|
| `lucene_bare_term` | A term with no field follows a field's value (`process_name:cmd.exe foo`). Carbon Black searches it in its default fields and requires it. In Elastic's and Graylog's dialects this is a hint. |
| `lucene_elasticsearch_only` | Elasticsearch syntax that Carbon Black reads literally: `_exists_:field`, a one-sided range `field:>10`, an escaped wildcard in a field name. |
| `cbc_unknown_field` | A field name within two edits of a process search field (`process_nmae`), with that field as the suggestion. A name far from every known field MUST NOT be reported, since the engine's list may lack it. |

#### Query validation

| Check | Carbon Black Cloud |
|-------|--------------------|
| `opentide validate` (offline) | yes: the block's `query`, and each `system: carbon_black_cloud` hunt |
| `opentide validate query` (offline) | yes: the block's `query`, and `.lucene` files |
| `opentide validate query --live` | yes, the block's `query` only: `POST /api/investigate/v2/orgs/{org_key}/processes/search_validation`, which parses the query and runs no search. `valid: true` passes; any other `valid` fails the query |
| `opentide query` | yes: a process search, language `lucene` |

`search_validation` is the reference for whether a query is valid. Its `valid: true` can also mean that nothing was checked: Carbon Black documents the answer `"valid": true` with the message "Unable to validate no data available" for an organization with no data.

A workspace declares no fields for this platform: [visibility](../visibility.md#column-types) has no column types for `carbon_black_cloud`, because the vendor defines the whole process search schema.

### Exclusions

The entry, the file, the dates and the codes are in [exclusions](../exclusions.md). This section is what the platform adds.

- **Mode:** inline.
- **Target:** Lucene, around `query`: `(<query>) AND NOT ((E1) OR (E2))`.
- **Operators:** `is` with numbers and booleans; `cidr` on a netconn address field. A string with `is`, `contains`, `starts_with` or `ends_with`, and `cidr` on any other field, are `exclusion_operator_unsupported`.
- **Why no strings (unverified):** Broadcom documents that search normalises tokens to lower case and `\` to `/`, that a leading wildcard is refused on command lines, and that wildcards are ignored in quotes. It does not say which fields are tokenised, so whether `field:value` is an equality or a token match is not known: an `is` that matched one token would exclude more than its author wrote. Probe: on a test tenant, watch a two-token value against `process_name`, `process_username` and `process_cmdline`.
- **Networks:** the Developer Network's field reference documents ranges on the netconn address fields: `netconn_ipv4:192.168.0.0/24` and, colons quoted, `netconn_ipv6:"2001:db8::/127"` ([Search Fields](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-fields/), "Address Tokenization"); the user guide says CIDR notation works for IPv4 and for IPv6 with its colons escaped. `cidr` compiles to that form: `F:v` on `netconn_ipv4`, `netconn_local_ipv4`, `netconn_remote_ipv4` and `netconn_proxy_ipv4`, and `F:"v"` on the four `_ipv6` fields, several ranges joined with `OR`. A range of the other IP version on a field, and `cidr` on any other field (`device_internal_ip` is a plain string), are `exclusion_operator_unsupported`. The `/` is written bare, as both documents write it; the Lucene special characters the user guide lists do not include it. Not yet seen on a tenant: one watchlist query with two ranges is the probe.
- **Missing fields:** an event without the field does not match the term, so `NOT` keeps it.
- **`raw`:** an expression that is removed (`device_name:build\-01`). It is how a string is excluded here today.
- **Goldens:** [carbon_black_cloud.yaml](../../fixtures/exclusions/compiled/carbon_black_cloud.yaml).

### Report tags and severity

Deploy always tags the report with:

1. The block `status` (required on every platform block, [platforms](index.md#shared-platform-block)).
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
| `DISABLEMENT` or `DELETION` | The rule's report (its title and its IOC) is deleted, whatever other IOCs it holds. No such report: nothing to do. Carbon Black Cloud has no disabled state, so a `DISABLEMENT` is a delete wherever a run that cannot persist state must not delete ([deployment](../deployment.md#in-a-run-that-cannot-persist-state)). |
| any other | A missing report is created with the rule's IOC alone and added to the watchlist. The rule's existing report (its title and its IOC) is replaced: its `iocs_v2` becomes the rule's IOC alone (an IOC of any other id is removed), and its `description`, `tags`, and `severity` become the rule's. A report the tenant already holds as the deploy would send it is not written. |

`metadata.uuid` is the IOC id, so a later deploy replaces that IOC instead of adding a second one.

The create is a `POST .../reports`, then a `PUT .../watchlists/{id}` that adds the new report's id to the watchlist's `report_ids`. A report the watchlist does not list is one no later deploy finds, so when the `PUT` fails the deploy deletes the report it created (`DELETE .../reports/{id}`) and fails the rule with the `PUT`'s error. When that delete fails too, the failure names the report's id, which no deployment state keeps.

When the `POST` gets no clear answer (no answer, a `408`, a `5xx`, or a `2xx` that does not read), the tenant may hold a report that no watchlist lists. It detects nothing, and no endpoint lists it, so no later run finds it. Deploy MUST NOT send the create again in that run, and MUST fail the rule with a message that names the report's title and says that it may be left on no watchlist, to be deleted in the console ([opentidehq/opentide#4853](https://github.com/opentidehq/opentide/issues/4853)). The next deploy creates the report.

The lookup reads a report as not the rule's only when its `title`, its `iocs_v2` and each IOC's `id` are absent, `null` or of their type. A report where one of them has another type, a report that is not an object, and a `report_ids` that is not a list of strings can't be read: deploy MUST fail the rule and write nothing. Such a report could be the rule's own, and an id left out would be dropped from the watchlist deploy writes back.

#### Reports of the same title

A title proves nothing: a person can give a report of their own a rule's `name`. A report titled with the rule's `name` that holds no IOC whose id is the rule's `metadata.uuid`, one with no IOC at all included, is not the rule's. It is a person's, another rule's, or this rule's from before its `metadata.uuid` changed, and nothing on the tenant tells which:

- a write leaves it and creates the rule's own report beside it, as when the watchlist holds none;
- a `DISABLEMENT` or `DELETION` leaves it;
- [drift](../drift.md) does not compare the rule with it: a rule expected present is `missing`. A report of the title whose `iocs_v2` does not read as a list is `unreadable` when the watchlist holds no report of the rule.

A deploy that creates a report beside one, or finds only such a report to delete, warns `carbon_black_report_name_shared`, naming the title and the other report's id. Later deploys that find the rule's own report do not repeat it. When several reports are the rule's, the last one the watchlist lists is its own, and the others are [cleaned](#reports-shared-before-14).

Not verified on a live console: that a watchlist accepts two reports of one title, and whether an edit of a report in the console keeps its IOCs' ids. If it does not, the next deploy creates the rule's report again beside the edited one, with the warning.

#### Reports shared before 1.4

Through 1.3 a block's `report` could name a report other rules used too, so one report held several rules' IOCs. After 1.4 such a rule deploys to its own report on its next deploy, and the old report would still hold its IOC, so the rule would alert twice. On every deploy of a rule, whatever its status, deploy MUST:

1. read every report of the watchlist (it reads them all to find the rule's own);
2. in each report other than the rule's own that holds an IOC whose id is the rule's `metadata.uuid`, remove that IOC (`PUT .../reports/{id}`, the report otherwise as held);
3. delete such a report (`DELETE .../reports/{id}`) when it is left with no IOC.

Each such change is reported as an unraised warning naming the report: `report_ioc_removed` when the report keeps other IOCs, `report_auto_deleted` when it was deleted. This happens after the rule's own report is written, so the rule is never without a report that alerts. A report titled with another rule's `name` that holds this rule's IOC is that other rule's report: its own deploy also removes the foreign IOC, and either deploy leaves the same result.

After a rename, the report under the old title is production's until the production run renames it. A run that cannot persist state, on a tenant that is [production's](../deployment-state.md#tenants-of-one-backend), MUST NOT delete or edit another report: when only a report under another title holds the rule's IOC it writes nothing and raises `deployment_state_shard_kept`, and the production run after the merge writes the new report and removes the old one. The exception is a rule this change alone holds in its [inflight id record](../deployment-state.md#inflight-id-record) and the target branch's tip does not deploy there: its copy moves with the rename.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run. Carbon Black Cloud needs no lookup and no adoption: the address of the rule is derived from the rule, the IOC id, the lower-case `metadata.uuid`, held by the rule's own report, which deploy already writes as the only IOC of the report and replaces on every deploy, so the IOC is the rule's address ([Deploy](#deploy)). A rerun, or a second open change that deploys the same rule to the tenant, therefore addresses the same remote rule and never creates a second one. Deploy MUST NOT list the tenant's rules to find a rule it created earlier. The [deploy decisions](../deployment-state.md#deploy-decisions) that need a marker lookup (adoption, row 3b) do not apply: there is no binding that can go stale.

**The inflight id record.** A pull or merge request run that created or updated the rule on a tenant records the derived address, the IOC id (the lower-case `metadata.uuid`), in `.opentide/inflight/deployment/<uuid>.json` under `platforms.carbon_black_cloud.<tenant>`, and under `changes.carbon_black_cloud.<tenant>` the change that holds it ([inflight id record](../deployment-state.md#inflight-id-record)). It does so, so that `opentide deploy retire-staging` can remove the staging copy of a change that closed, under this rule: on a tenant that only a `PREVIEW` run reaches, the address is always recorded, because the record is that tenant's state; on a tenant that accepts `RELEASE`, it is recorded only when production does not deploy that address there (a new rule, or a renamed address until the change merges). A run with no change metadata, and a dry run, write no record. The platform keeps no shard binding, so the record is never read to find the rule: it is read only by retire.

Carbon Black Cloud keeps its own report id, which the record does not hold. Retire finds the report by the recorded IOC id across every watchlist of the org, not only the tenant's `setup.watchlist`: a block may name its own `watchlist`, and the closed change's block is not on the default branch retire runs from, so retire cannot know which watchlist the copy was written to. This is a read of the watchlists' reports (as every deploy already makes of one watchlist), not a lookup by a marker to create or adopt.

**Retiring a closed pull request.** `retire-staging` removes the closed (unmerged) change from every list that names it. When no open change and no merged change holds the binding, the rule is deleted on the tenant, whether or not the default branch holds it, after the ownership check below, and never when a shard, or another record's binding or `displaced` or `duplicates` entry, binds the address; the binding is then removed. On a tenant that accepts `RELEASE`, retire also never deletes an address the fetched default-branch tip would deploy there (a rule on the tip that targets this platform and tenant with the same address). A failed ownership check leaves, it never fails: when a shard or another record binds the address, when the platform's own check below fails, or when the tip would deploy the address, retire leaves the rule, removes this record's binding, and logs `staging_retired` as left. `staging_retire_failed` is only for a delete the vendor refused or an answer retire cannot read. Limitation: unmerged content left on a tenant that deploys by both strategies is overwritten at that rule's next production deploy, as on any both-strategies tenant today. A binding that still lists a merged change is kept ([deployment state](../deployment-state.md#closed-without-merging)); on a tenant that accepts `RELEASE` the production fold removes it, because production deploys that address. A binding still held by another open or merged change deletes nothing. Retire never writes a shard. The scheduled run is a sweep over every record: it also retires a `PREVIEW`-only tenant's binding whose rule the default branch tip no longer holds, or no longer targets at that platform or tenant, and that no open change lists. For a binding that qualifies, per tenant, once the guard across [the organization](#tenants-of-one-organization) has not left it:

1. `GET /threathunter/watchlistmgr/v3/orgs/{org_key}/watchlists`, then `GET .../reports/{id}` for each distinct report id in the `report_ids` of **every** watchlist the listing returns (a report listed by two watchlists is read once and is one report). A watchlist with a `classifier` (one subscribed to a feed) holds no report a deploy writes and is skipped. A listed report answered with Carbon Black Cloud's own not-found for that report, a `404` whose body is JSON and names the report id requested, no longer exists and holds nothing. Any other `404` (a route's, or one whose body does not read so) is a failed read. When every listed report answers `404`, retire fails anyway (`staging_retire_failed`, the binding kept): that pattern is a misrouted base URL, not a tenant whose reports all vanished. The message names those report ids and their watchlists. If Carbon Black Cloud keeps a deleted report's id in `report_ids` ([not verified](#pull-request-staging)), a watchlist whose only listed ids are such dangling ids fails every retire in that organization until the ids are removed from the watchlist, by hand or by a deploy that rewrites `report_ids`; retire never edits a watchlist. That is the safe failure: a copy is never forgotten unread. A report is the rule's when its `iocs_v2` holds an entry whose `id` is the recorded IOC id, exactly. A listing that is not `{results: [...]}` with each watchlist's `name`, and a `report_ids` array for each watchlist without a `classifier`, or a report answer that is not a JSON object whose `id` is the report id requested and whose `iocs_v2` is an array of objects each with an `id`, is `staging_retire_failed` (error, exit 1), nothing is deleted, and the binding is kept: a report that cannot be read could be the rule's. This holds for every report in the organization, including one no opentide rule wrote: one report that answers `403`, or lacks `iocs_v2`, fails every Carbon Black Cloud retire in the organization until it reads, because the closed change's watchlist is unknown and the unread report could hold its copy. The message names the report and its watchlists. Deploy writes one report per rule, but a run that stops while it renames a rule leaves two, the new title's and the old one's ([opentidehq/opentide#4856](https://github.com/opentidehq/opentide/issues/4856)): steps 2 and 3 apply to each report that holds the IOC.
2. No report holds that IOC, every report listed by every watchlist having been read: nothing is sent and the report counts as deleted. When any read failed, absence is not proven, and the binding is `staging_retire_failed` and kept.
3. A report that passes the ownership check is deleted with `DELETE /threathunter/watchlistmgr/v3/orgs/{org_key}/reports/{id}`, the delete a `DELETION` and a failed create already make ([Deploy](#deploy)), `{id}` the report's id. A `2xx` is deleted; a `404` counts as deleted only when it is the not-found for that report, as step 1 reads it. Any other answer is `staging_retire_failed` (error, exit 1) and keeps the binding, with the closed change in its list, so the next run retries ([deployment state](../deployment-state.md#closed-without-merging)). A refusal for one report does not stop the delete of another the rule holds, except a `401`, which refuses the token.

**Ownership before delete.** The IOC id is a bare uuid that deploy writes, and the report is the rule's own, so a report is proven opentide's only when it holds exactly one IOC and that IOC's id is the record's `object_uuid` (deploy replaces `iocs_v2` with the rule's IOC alone, and no report is shared between rules). A report that holds that IOC among others is never deleted: retire does not edit it, leaves the report, removes this record's binding, and logs `staging_retired` as left, with a message that the object was not proven opentide's. Beside one, a report that passes the check is still deleted. The title is not part of the check, because the rule `name` of the closed change is not on the default branch.

**Not verified.** That deleting a report also removes its id from the watchlist's `report_ids`, or leaves a dangling id the next read answers with a `404` (`unreadable` in drift; in retire, a watchlist whose only ids dangle fails every retire of the organization until they are removed, step 1); that the delete path is the `.../reports/{id}` of the spec under the watchlist manager base shown above; that a feed-subscribed watchlist answers a `classifier` and no report opentide writes. Retire reads one report per distinct id across the org's watchlists, against the same rate limit as deploy: a cost retire accepts, since the IOC id is unique (the rule's uuid) and a missed copy would be forgotten and orphaned. [Deployment](../deployment.md#retiring-deleted-rules) keeps its own row for `--prune`, which this section does not change. No live console has been run through a retire.

#### Tenants of one organization

This is the platform's case of [tenants of one backend](../deployment-state.md#tenants-of-one-backend), which holds for a pull request run's deletes as well as for retire.

Two configured tenants whose console `url` (scheme and host compared case-insensitively, a trailing `/` ignored) and `org_key` are equal reach one Carbon Black Cloud organization, whatever their watchlists. A configured tenant whose `url` or `org_key` this run cannot resolve (an environment variable or secret it names is unset, as it often is for the production tenant in a staging job) counts as being of the same organization as the tenant retired, for the guard below: retire cannot show that it is a different organization, so the guard leaves rather than deletes what such a tenant's tip would deploy ([opentidehq/opentide#4566](https://github.com/opentidehq/opentide/issues/4566), 1.12). Deploy keeps them apart only by watchlist, and retire searches every watchlist of the organization, so retire cannot tell a staging copy on one of them from production's report on another by the tenant it retires. The [`RELEASE`-tenant guard](../deployment-state.md#the-release-tenant-guard) is therefore read across the organization: retire, on any tenant, never deletes an IOC id that the fetched default-branch tip would deploy on any configured tenant of the same organization that accepts `RELEASE` (a rule on the tip that targets `carbon_black_cloud` and that tenant, its IOC id the rule's lower-case `metadata.uuid`). Such a binding is left before any read: nothing is sent, the binding is removed, and `staging_retired` is logged as left, naming the production tenant. The tip is read and routed as the guard reads it; when it cannot be, no IOC id is deleted on any tenant of that organization (`staging_retire_failed`, the binding kept). Because a rule production deploys in the organization is left before its reports are read, two reports holding its IOC (the staging copy and production's) no longer fail every retire; two holders remain `staging_retire_failed` only for a rule no `RELEASE` tenant of the organization deploys. Limitation: when both exist, the staging copy left on the staging tenant's watchlist is not removed, since retire cannot tell it from production's report by the IOC alone. It alerts beside production's report until it is removed by hand; a production deploy removes the rule's IOC only from other reports of its own watchlist ([Reports shared before 1.4](#reports-shared-before-14)).

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET /threathunter/watchlistmgr/v3/orgs/{org_key}/watchlists`, the watchlist by name (the last match), then `GET .../reports/{id}` for each of its `report_ids`. The rule is the report whose `title` is the rule's trimmed `name` (the last of that title); its IOC is the `iocs_v2` entry whose `id` is the rule's uuid.
- **Expected body.** Drift compares against the compiler's deploy body, not the dry run's writes.
- **Not found.** There is no per-rule signal: absent means no report of that title, or no watchlist. A `404` on the watchlist listing is `not_reached`; a `404` on a listed report is `unreadable`; `401` and `403` are `not_reached`.
- **Shapes.** Listing: `{results: [{id, name, report_ids}]}`. Report: `{id, title, description, severity, tags, timestamp, iocs_v2: [{id, match_type, values, field, link}], link, visibility}`.
- **Disablement.** The disable deletes, so a rule expected disabled is in sync only when absent.
- **One IOC.** The rule's report holding any IOC besides the rule's own is `drifted`, with an `added` difference at `iocs_v2.<that IOC's id>`; the deploy replaces `iocs_v2`. The report is compared with its IOCs keyed by id, so their order is never a difference.
- **The rule's IOC in another report.** A report reached by another title is not the rule's, and is not part of the rule's verdict: the deploy removes the rule's IOC from it ([Reports shared before 1.4](#reports-shared-before-14)).
- **Unverified.** The shapes beyond the deploy code; the members a real tenant adds; the report `404` body (retire reads it as naming the report id; one that does not is a failed read, which is the safe failure); `429`; the number forms of `severity` and `timestamp`.

The fixtures of this read-back are synthetic: no recorded Carbon Black Cloud answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, external ids
- [deployment-state.md](../deployment-state.md) — `external_id_unused` in migration; Carbon Black Cloud has no shard entry
- [rule-1.0.md](../objects/rule-1.0.md) — `response.alert_severity`, `detection_model`
- [validation.md](../validation.md) — Lucene query validation, offline and `--live`
- [configuration.md](../configuration.md) — tenant `watchlist`

## Defaults & overrides

| Field | Default |
|-------|---------|
| `watchlist` | tenant setup `watchlist` |
| Report title | Tide rule `name`, trimmed |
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
    tags:
      - windows
      - execution
```

Fixture: [fixtures/platforms/carbon-black-cloud.yaml](../../fixtures/platforms/carbon-black-cloud.yaml). A hunt with `system: carbon_black_cloud`: [fixtures/valid/rule-1.1-search-language.yaml](../../fixtures/valid/rule-1.1-search-language.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.19 | 2026-12-24 | [Exclusions](#exclusions): `cidr` compiles on the netconn address fields in the form the Developer Network documents (`netconn_ipv4:192.168.0.0/24`, `netconn_ipv6:"2001:db8::/127"`), instead of `exclusion_operator_unsupported`; any other field stays unsupported ([exclusions](../exclusions.md) 1.3). |
| 1.18 | 2026-12-24 | Erratum, [Retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4856](https://github.com/opentidehq/opentide/issues/4856)): every report that holds the rule's IOC alone is deleted. Two of them, which a rename cut off halfway leaves, were `staging_retire_failed` in every run, and both went on alerting. Schema id unchanged. |
| 1.17 | 2026-12-24 | Erratum ([opentidehq/opentide#4853](https://github.com/opentidehq/opentide/issues/4853)): a report create with no clear answer fails the rule with a message that names the report it may have left on no watchlist. Schema id unchanged. |
| 1.16 | 2026-12-24 | Erratum, [Deploy](#deploy) ([opentidehq/opentide#4825](https://github.com/opentidehq/opentide/issues/4825)): a report or a `report_ids` with a member of an unexpected type fails the rule. Read as someone else's report, the rule was created twice. |
| 1.15 | 2026-12-24 | Errata, for a run that cannot persist state on a tenant that is production's: a rename leaves the report under the old title ([opentidehq/opentide#4748](https://github.com/opentidehq/opentide/issues/4748)), and a `DISABLEMENT` is kept as a `DELETION` is ([opentidehq/opentide#4749](https://github.com/opentidehq/opentide/issues/4749)); each had deleted production's report. |
| 1.14 | 2026-12-24 | [Reports of the same title](#reports-of-the-same-title) ([opentidehq/opentide#4653](https://github.com/opentidehq/opentide/issues/4653)): a report is the rule's only with the rule's title and its IOC. A deploy never replaces or deletes one that only shares the title; it creates the rule's own beside it and warns `carbon_black_report_name_shared`. Schema id unchanged. |
| 1.0 | 2026-09-30 | Initial field contract from the Carbon Black configuration model, loader, and deployer. |
| 1.1 | 2026-10-16 | `rule_id_bundle` is removed. Legacy external-id keys fail `external_id_in_rule`, and migration removes them as `external_id_unused` ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Identity stays `metadata.uuid` for the IOC and the title for the report. Schema id unchanged. |
| 1.2 | 2026-12-04 | The block table names its model (`CarbonBlackConfig`), so opentide's field descriptions are checked against it. `organizations` has no `organization` alias: opentide refuses that key as an unknown field. Schema id unchanged. |
| 1.3 | 2026-12-13 | Drift read-back: the watchlist, report and IOC reads, the compiler's deploy body as the expectation, the not-found signal (none per rule), the shapes, and the disablement expectation (a disable deletes). Rules sharing a report are an open deploy defect ([drift](../drift.md) 1.4). Unverified: shapes beyond the deploy code, members a real tenant adds, the report `404` body, `429`, number forms. Fixtures synthetic. Schema id unchanged. |
| 1.4 | 2026-12-16 | One rule, one report ([RFC 0032](../../rfcs/0032-carbon-black-one-rule-one-report.md), [opentide#3619](https://github.com/opentidehq/opentide/issues/3619)): `report` is removed, and a block that sets it fails `carbon_black_report_removed`; migration removes the key. The report's title is the rule's `name`, and it holds exactly one IOC, the rule's: an update replaces `iocs_v2`, `tags`, and `severity` (no merged tags, no severity that only rises). Two rules that would deploy to one report fail `carbon_black_report_collision`. A deploy removes the rule's IOC from any other report of the watchlist and deletes a report it leaves empty. A report the watchlist refuses is deleted again, its id named when that fails ([opentide#3682](https://github.com/opentidehq/opentide/issues/3682)). Drift: a foreign IOC in the rule's report is `drifted`; the shared-report deploy defect is fixed ([drift](../drift.md) 1.12). Schema id unchanged, as in 1.1. |
| 1.5 | 2026-12-18 | The first report tag is the block `status`, which every platform block requires ([specifications#50](https://github.com/opentidehq/specifications/issues/50)): the note on an omitted `status` becoming the tag `None` is removed, as no valid block omits it. Schema id unchanged. |
| 1.6 | 2026-12-21 | Pull-request staging: no lookup, the IOC id is `metadata.uuid`; a pull or merge request run records it in the inflight id record, and `retire-staging` deletes the report that holds only that IOC (`DELETE .../reports/{id}`, none found counted as deleted); a report that holds other IOCs is kept and reported (`staging_retire_failed`). ([RFC 0041](../../rfcs/0041-pull-request-staging.md), [opentide#4228](https://github.com/opentidehq/opentide/issues/4228)). The record is kept for a `PREVIEW`-only tenant's address always, and for a tenant that accepts `RELEASE` only for an address production does not deploy there; retire deletes a binding with no open and no merged holder whether or not the default branch holds the rule, after the ownership check and never when a shard or another record binds it. Schema id unchanged. Retire never deletes an address the fetched default-branch tip would deploy on a tenant that accepts `RELEASE`; a failed ownership check, a shard or other record binding the address, or that guard leaves the rule, removes the binding, and logs `staging_retired` as left (`staging_retire_failed` stays for a refused delete or an unreadable answer); limitation: unmerged content on a both-strategies tenant is overwritten at the rule's next production deploy. |
| 1.7 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4434](https://github.com/opentidehq/opentide/issues/4434)): a watchlist listing or report answer that does not read as its shape (a report's `id` the one requested, `iocs_v2` an array of objects with an `id`) is `staging_retire_failed` with the binding kept, and so are two or more reports holding the recorded IOC. |
| 1.8 | 2026-12-23 | Erratum, [retiring a closed pull request](#pull-request-staging) ([opentidehq/opentide#4434](https://github.com/opentidehq/opentide/issues/4434)): retire looks for the recorded IOC across every watchlist the listing returns, not only `setup.watchlist`, since a block's own `watchlist` is not known from the default branch; a feed-subscribed watchlist (`classifier`) is skipped, a listed report answered with Carbon Black Cloud's own not-found for it (a JSON `404` naming the report id) holds nothing, any other `404` is a failed read, and every listed report answering `404` fails anyway, and the IOC counts as gone only when every listed report was read; two or more holders stay `staging_retire_failed`. |
| 1.9 | 2026-12-23 | [Query language](#query-language): the rule query and a `system: carbon_black_cloud` hunt are one language, Lucene over process search fields, checked in the engine's Carbon Black dialect, whose codes (`lucene_bare_term`, `lucene_elasticsearch_only`, `cbc_unknown_field`) and checks are now stated, with `search_validation` as the reference ([specifications#70](https://github.com/opentidehq/specifications/issues/70)). Records what opentide does; no field change. Schema id unchanged. |
| 1.13 | 2026-12-23 | [Tenants of one organization](#tenants-of-one-organization) are this platform's case of [tenants of one backend](../deployment-state.md#tenants-of-one-backend) (deployment-state 1.45, [opentidehq/opentide#4606](https://github.com/opentidehq/opentide/issues/4606)), which extends the guard to pull request runs. |
| 1.12 | 2026-12-23 | Erratum, [tenants of one organization](#tenants-of-one-organization) ([opentidehq/opentide#4566](https://github.com/opentidehq/opentide/issues/4566)): a configured tenant whose `url` or `org_key` the run cannot resolve (an unset environment variable or secret) counts as of the same organization for the `RELEASE`-tenant guard, so retire leaves, rather than deletes, an IOC id the tip deploys on such a tenant. |
| 1.11 | 2026-12-23 | [Exclusions](#exclusions): inline for numbers and booleans; string operators and `cidr` unsupported until verified ([exclusions](../exclusions.md) 1.0, [RFC 0025](../../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.10 | 2026-12-23 | Erratum, [pull-request staging](#pull-request-staging) ([opentidehq/opentide#4566](https://github.com/opentidehq/opentide/issues/4566)): [tenants of one organization](#tenants-of-one-organization) (equal console `url` and `org_key`) share retire's org-wide search, so the release-tenant guard is read across them: retire never deletes, on any tenant, an IOC id the tip deploys on a `RELEASE` tenant of the same organization, and leaves it before any read (`staging_retired` left, binding removed). This closes a retire that deleted production's report (staging copy gone, production's the only holder) and the permanent two-holder failure. New validation and deploy error `carbon_black_tenant_watchlist_shared`: a block that resolves to one watchlist on two tenants of one organization would make staging overwrite production's report. Stated: a watchlist whose only ids dangle, and one unreadable report anywhere in the organization, each fail every retire there until fixed (the safe failure). |
