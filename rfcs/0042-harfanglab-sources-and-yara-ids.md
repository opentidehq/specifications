# RFC 0042: HarfangLab source ids per kind, and YARA file ids from the create answer

- **RFC:** 0042
- **Title:** HarfangLab source ids per kind, and YARA file ids from the create answer
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-21
- **Issue:** [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227) (epic); findings [#4194](https://github.com/opentidehq/opentide/issues/4194), [#4207](https://github.com/opentidehq/opentide/issues/4207), [#4208](https://github.com/opentidehq/opentide/issues/4208), [#4209](https://github.com/opentidehq/opentide/issues/4209)
- **Related:** [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) 1.11, [deployment-state](../specs/deployment-state.md) 1.21, [drift](../specs/drift.md) 1.16, [RFC 0010](0010-deployment-external-ids.md), [RFC 0024](0024-drift-detection.md), [RFC 0034](0034-deploy-verification.md)

## Summary

HarfangLab keeps Sigma rule sources and YARA file sources apart, so a tenant needs one source id per kind (`sigma_source_id`, `yara_source_id`), and the old `source_id` becomes a deprecated fallback. The tenant assigns a YARA file's id itself, so deploy records the id the create answer gives in deployment state and addresses the file by it; Sigma rules keep being addressed by `metadata.uuid` and keep no state. Drift compares the members that each kind holds, and compares `content` without its final newlines.

## Motivation

All four findings were observed on a HarfangLab 6.3.25 dev tenant (opentide `development` at `db5413b89`) and recorded in opentide issues. They are the only vendor facts this RFC states.

1. **One source id cannot serve both kinds** ([#4207](https://github.com/opentidehq/opentide/issues/4207)). Sigma rule sources and YARA file sources have separate source ids, and a write that names a source of the other kind is answered 404. The spec said only "the tenant `source_id` is sent with the rule", which is wrong for one of the two kinds on every tenant.
2. **The tenant chooses a YARA file's id** ([#4194](https://github.com/opentidehq/opentide/issues/4194)). It ignores the id opentide sends in the create body (observed as `<source_id>-<name>`). An update, a verification or a drift read by the rule's uuid gets a 404, and a delete by uuid reads "already gone" (a 404 with a `detail`) while the file stays live. The 1.7 row ("a YARA file is therefore created under the id its update and delete use", [opentide#3574](https://github.com/opentidehq/opentide/issues/3574)) rested on a tenant that keeps the id it is sent.
3. **The tenant strips the final newline of a Sigma `content`** ([#4208](https://github.com/opentidehq/opentide/issues/4208)). Drift compared `content` exactly, so every Sigma rule read as drifted.
4. **The YARA body was incomplete** ([#4209](https://github.com/opentidehq/opentide/issues/4209)). It omitted `enabled`, `block_on_agent` and `quarantine_on_agent`, then counted the tenant's values for them as differences. The tenant does not let a YARA file change `enabled`.

Affected: every HarfangLab tenant (finding 1), every YARA file opentide manages (2, 4), and every Sigma rule drift reads (3).

## Detailed design

### Affected specs

- [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) 1.11: the Summary, a new [Tenant setup](../specs/platforms/harfanglab-1.0.md#tenant-setup) section, [Deploy](../specs/platforms/harfanglab-1.0.md#deploy) (with [YARA files](../specs/platforms/harfanglab-1.0.md#yara-files)), [Drift read-back](../specs/platforms/harfanglab-1.0.md#drift-read-back), Defaults, History.
- [deployment-state](../specs/deployment-state.md) 1.21 and `schemas/deployment.state.1.0.schema.json`: `harfanglab` joins the shard, for YARA files; a [section](../specs/deployment-state.md#harfanglab-yara-files) states how the decision table changes for them.
- [drift](../specs/drift.md) 1.16: the read endpoint row and the deploy-defect row.
- [deployment](../specs/deployment.md) 1.15, [platforms](../specs/platforms/index.md) 1.27: the rows that said HarfangLab keeps no state.
- [validation](../specs/validation.md) 1.38: the advisory `harfanglab_source_id_deprecated`.
- `fixtures/drift/harfanglab/` and `fixtures/deployment/valid/`. Schema id `platform::harfanglab::1.0` is unchanged: no block key changes.

### A. Tenant setup

`[tenants.setup]` for `harfanglab` gains two optional keys:

| Key | Sent as | In |
|-----|---------|----|
| `sigma_source_id` | `source_id` | a `SigmaRule` body |
| `yara_source_id` | `source_id` | a `YaraFile` body |

A write MUST NOT send one kind's source id with the other kind. The `source_id` key is deprecated: while it is set it is the fallback for a kind whose own key is not set, which is the behaviour before this change, so an existing configuration keeps deploying. Validation warns `harfanglab_source_id_deprecated` (a warning, never an error). A rule of a kind with no key and no fallback fails to compile, `compile_missing_field`, naming the key to set; it was sent with no source before.

### B. YARA file identity

- Deploy creates a YARA file with a `POST` to the `YaraFile` endpoint and keeps the `id` of the create answer in deployment state, as text, per (platform, tenant), under `platforms.harfanglab.<tenant>`. HarfangLab is state-backed for YARA files only.
- Update, read-back (drift, verification) and delete address the recorded id. The name is not used to address a file that has one, so the id survives a rename.
- A YARA rule with no recorded id (created before this change, or whose create answered no id) is found by a lookup by source and name over the tenant's YARA files, the list filtered by `source_id` and `name`. The lookup MUST be complete: every page is read, or the lookup does not count. One match is the file, and its id is recorded. This also finds a file an earlier deploy created under an id the tenant chose.
- A deletion is "already gone" (`skipped`) only when the tenant answered not found (a 404 whose JSON has a string `detail`) for the file's own recorded id, or when a complete lookup by source and name found none. A 404 for the rule's uuid alone is never "already gone". An incomplete lookup, or more than one match, fails the rule: never "already gone", never a delete.
- The id is read from the create answer. How the tenant forms it (the observation in #4194 is `<source_id>-<name>`) is vendor behaviour this spec does not rely on, and nothing builds an id from the source id or the name.
- The lookup is an exception to deployment state's "Deploy MUST NOT rediscover an id by listing remote rules": it applies to a HarfangLab YARA file with no binding and to nothing else.

### C. Drift read-back

Members compared, per kind:

| Kind | Members |
|------|---------|
| Sigma | `name`, `content`, `source_id`, `enabled`, `global_state`, `hl_status`, `block_on_agent`, `quarantine_on_agent`, `rule_confidence_override`, `rule_level_override` |
| YARA | the same without `enabled` |

`content` is compared without the newlines that end it, on both sides. Null and a missing member are the same; a member the body leaves out, or sends null, is never a difference, whatever the tenant holds there (an override the author did not set keeps the tenant's value); a value that is not null, a boolean, a text or a whole number is a difference; a member outside a kind's list never causes a difference. The YARA body sends `block_on_agent` and `quarantine_on_agent`, derived from `action` exactly as the Sigma body derives them, and does not send `enabled`. The YARA read is at `YaraFile/{recorded id}/`.

### D. Fixtures

`fixtures/drift/harfanglab/`: the YARA bodies and answers carry `block_on_agent` and `quarantine_on_agent`. `sigma_content_without_its_final_newline`, `yara_disabled_by_hand` and `yara_enabled_member_held_true` become `in_sync`; `yara_member_added_on_the_tenant` is a `changed` `quarantine_on_agent`; `sigma_content_with_a_trailing_space` is new and stays `drifted` at `content`. The bodies stay synthetic: the README says which verdicts rest on the 6.3.25 observations. `fixtures/deployment/valid/` shards gain a `harfanglab` binding.

### Upgrade path

- A configuration with `source_id` keeps deploying and warns. Setting `sigma_source_id` and `yara_source_id` and removing `source_id` is the repair for a tenant whose two sources differ.
- A YARA file an earlier deploy created has no binding. The first deploy, drift or verification finds it by the lookup and records its id; the shard is then committed like any other.
- A Sigma rule is unaffected.

## Drawbacks

- YARA becomes state-backed. A lost or uncommitted shard no longer loses the handle on the file, because the lookup finds it again, but until the lookup runs a create is refused where state cannot be kept (`deployment_state_ignored`, `deployment_state_unpersisted`), as for every state-backed platform.
- A file with no recorded id costs a list call, read page by page, before it can be updated, verified, read or retired.
- Two kinds of source key, plus a deprecated one, are more configuration than one.

## Alternatives

- **Build the id as `<source_id>-<name>`.** Rejected. That is what the tenant was observed to do, not something HarfangLab documents, and it breaks on a rename (the id keeps the old name) and on any tenant version that forms ids differently.
- **Refuse a configuration that has `source_id`.** Rejected: it breaks every existing tenant on upgrade, for a key that worked before the finding. A warning has the same repair and no outage.
- **Two tenants with `manual = true`, one per kind.** The current workaround. Rejected: it splits one HarfangLab tenant into two configured tenants, with two sets of strategies, and the block's `sigma` or `yara` key already selects the kind.
- **Keep addressing a YARA file by name only.** Rejected: names are not unique across sources, and a rename would orphan the file.

## Unresolved questions

- HarfangLab does not document the lookup's filter or its paging. The spec names the filter by `source_id` and `name` and requires every page to be read; the create answer's `id` member and the list's paging are taken from the observation in #4194 and are listed as unverified in the platform spec.
- Whether the tenant strips the final newline of a YARA `content` too. Both kinds are compared without the newlines that end `content`, as a final newline never changes a rule.
- What a `PUT` to a recorded id answered 404 means (a file deleted on the tenant). The spec does not decide it; a deploy that meets it fails the rule rather than creating a second file.

## References

- opentide issues [#4194](https://github.com/opentidehq/opentide/issues/4194), [#4207](https://github.com/opentidehq/opentide/issues/4207), [#4208](https://github.com/opentidehq/opentide/issues/4208), [#4209](https://github.com/opentidehq/opentide/issues/4209), epic [#4227](https://github.com/opentidehq/opentide/issues/4227); [#3574](https://github.com/opentidehq/opentide/issues/3574) (the earlier fix this withdraws)
- [RFC 0010](0010-deployment-external-ids.md) (deployment state), [RFC 0024](0024-drift-detection.md) §11 (the HarfangLab notes), [RFC 0034](0034-deploy-verification.md) (deploy verification)
