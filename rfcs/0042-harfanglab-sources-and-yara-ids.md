# RFC 0042: HarfangLab source ids per kind, and YARA files adopted by marker

- **RFC:** 0042
- **Title:** HarfangLab source ids per kind, and YARA files adopted by marker
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-21
- **Type:** platform
- **Normative text:** [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) 1.18 (1.16 the source keys and drift comparison, 1.18 adoption), [deployment-state](../specs/deployment-state.md) 1.24, [deployment](../specs/deployment.md) 1.16, [drift](../specs/drift.md) 1.18, [platforms](../specs/platforms/index.md) 1.28, [validation](../specs/validation.md) 1.42. Where this RFC and a spec differ, the spec wins.
- **Issue:** [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227) (epic); findings [#4194](https://github.com/opentidehq/opentide/issues/4194), [#4207](https://github.com/opentidehq/opentide/issues/4207), [#4208](https://github.com/opentidehq/opentide/issues/4208), [#4209](https://github.com/opentidehq/opentide/issues/4209)
- **Related:** [RFC 0041](0041-pull-request-staging.md) (adoption and the inflight id record, which this builds on), [RFC 0010](0010-deployment-external-ids.md), [RFC 0024](0024-drift-detection.md), [RFC 0034](0034-deploy-verification.md), [RFC 0036](0036-sigma-language.md), [RFC 0043](0043-harfanglab-rule-block-corrections.md) (the block's keys and the request bodies)
- **Implementation:** opentidehq/opentide#4227 and the issues above

## Summary

Platform `harfanglab` (HarfangLab, `platform::harfanglab::1.0`) deploys through the `SigmaRule` and `YaraFile` endpoints of `api/data/threat_intelligence`. Its identity model splits by kind: a Sigma rule stays addressed by `metadata.uuid` with no state, and a YARA file, whose id the tenant assigns, **adopts** in the sense of [RFC 0041](0041-pull-request-staging.md) by a marker in its text, with the id kept in deployment state. A tenant gets one source id per kind. Schema id and block are unchanged; the change is **breaking** for a tenant with no source id configured.

## Motivation

1. **One source id cannot serve both kinds** ([#4207](https://github.com/opentidehq/opentide/issues/4207)): Sigma and YARA sources have separate ids, and the issue reports that the wrong kind returns 404.
2. **The tenant chooses a YARA file's id** ([#4194](https://github.com/opentidehq/opentide/issues/4194)): the issue reports that it assigns its own id and ignores the uuid sent, so update, verification and drift get a 404, and a removed rule prints "already gone" while the file stays live. The fix for [#3574](https://github.com/opentidehq/opentide/issues/3574) rested on the opposite.
3. **A Sigma `content` reads changed after every deploy** ([#4208](https://github.com/opentidehq/opentide/issues/4208)): the final newline.
4. **The YARA body was incomplete** ([#4209](https://github.com/opentidehq/opentide/issues/4209)): it omitted the block and quarantine flags and then counted the tenant's values as differences.

Choices:

- **Marker, not name.** A name is never a marker ([RFC 0041](0041-pull-request-staging.md)). The YARA `meta` `id` is already written by the decomposed form and travels in `content`, which survives a rename.
- **Source filter on the client.** A hand-made file in another source is not opentide's.

## Research

| Source | What it supports |
|--------|------------------|
| opentide issues #4194, #4207, #4208, #4209 (read 2026-12-22; `development` at `db5413b89`) | The findings above. #4209's evidence is HarfangLab 6.3.25 documentation and OpenTide code run on tenant data, not a recorded tenant answer |
| HarfangLab API | Django REST framework conventions (paging, ignored unknown query parameters) are assumed, not confirmed |

The stripping of a final newline was observed live on a HarfangLab 6.3.25 tenant (#4208, which names no kind). The behaviour of `enabled`, `block_on_agent` and `quarantine_on_agent` on a YARA file is documentation-derived and unconfirmed. No HarfangLab tenant was read while writing this RFC.

| Endpoint | Use | Auth | Errors |
|----------|-----|------|--------|
| `SigmaRule/`, `SigmaRule/{uuid}/` | Sigma create, update, read, delete | The tenant's `api_token` | A `404` with a JSON string `detail` is not found |
| `YaraFile/`, `YaraFile/{id}/` | YARA list, create, update, read, delete | The same | The same |

Least-privilege permissions and rate limits are not documented by any source read here.

## Detailed design

### 1. Affected specs

| Path | Version | Change |
|------|---------|--------|
| `specs/platforms/harfanglab-1.0.md` | 1.14 → 1.18 | Tenant setup; Deploy (Sigma rules, YARA files); Pull-request staging; Drift read-back |
| `specs/deployment-state.md` | 1.23 → 1.24 | `harfanglab` in the shard for YARA files; adoption table; deploy decisions; record |
| `specs/deployment.md` | 1.15 → 1.16 | Retiring deleted rules |
| `specs/drift.md` | 1.16 → 1.18 | Read endpoint, states, reason |
| `specs/platforms/index.md` | 1.27 → 1.28 | Identity row |
| `specs/validation.md` | 1.41 → 1.42 | `harfanglab_source_id_deprecated` |
| `schemas/deployment.state.1.0.schema.json` | | `harfanglab` maps to the verbatim tenant ids |
| `fixtures/platforms/harfanglab/`, `fixtures/drift/harfanglab/`, `fixtures/deployment/valid/` | | See Fixtures |
| `vocabularies/` | none | |

Adoption, rows 3b and 4 to 7, the inflight id record, the fold, retire and CI are [RFC 0041](0041-pull-request-staging.md)'s and are not restated; only what HarfangLab does differently is.

### 2. Complete block

This RFC changes no key: the blocks with every key are [RFC 0043](0043-harfanglab-rule-block-corrections.md)'s. A block holds one of `sigma` or `yara`. Sigma ([harfanglab-sigma-groups.yaml](../fixtures/platforms/harfanglab-sigma-groups.yaml)):

```yaml
configurations:
  harfanglab:
    enabled: true
    schema: platform::harfanglab::1.0
    status: STAGING
    maturity: Stable
    confidence: Strong
    action: Alert
    tags:
      - attack.initial_access
      - attack.t1078
    sigma:
      logsource:
        product: windows
        service: security
      selections:
        - name: logon
          field: EventID
          value:
            - 4624
            - 4625
        - name: account
          group: machine
          field: event_data.TargetUserName
          value: "$"
          modifiers:
            - endswith
        - name: account
          group: anonymous
          field: event_data.TargetUserName
          value: ANONYMOUS LOGON
        - name: account
          group: anonymous
          field: event_data.WorkstationName
          value: null
      condition: logon and not account
      false_positives:
        - Service accounts that log on interactively
```

YARA, decomposed form ([harfanglab-yara-multi-os.yaml](../fixtures/platforms/harfanglab-yara-multi-os.yaml)):

```yaml
configurations:
  harfanglab:
    enabled: true
    schema: platform::harfanglab::1.0
    status: STAGING
    maturity: Stable
    confidence: Moderate
    action: "Alert & Block"
    tags:
      - attack.defense_evasion
      - attack.t1027
    yara:
      meta:
        context:
          - file
          - memory
        os:
          - Windows
          - Linux
        arch:
          - x64
        score: 100
        classification: packer
      imports:
        - math
      condition: |
        math.entropy(0, filesize) > 7.9
```

YARA, signature form (the author writes the `meta` `id`, which is the marker):

```yaml
configurations:
  harfanglab:
    enabled: true
    name: ""                        # empty: the rule's name
    schema: platform::harfanglab::1.0
    status: STAGING
    flags: [pilot]
    tenants: [hl-eu]
    contributors: [Detection team]
    maturity: Stable                # hl_status; a blocking action needs Stable
    confidence: Strong              # rule_confidence_override
    action: "Alert & Block"         # global_state and the agent flags
    yara:
      signature: |
        rule Loader_Stage1 {
          meta:
            id = "00000000-0000-4000-8003-000000000150"
            context = "file,memory"
          strings:
            $cfg = { 43 46 47 21 [4-16] 00 01 }
          condition:
            $cfg
        }
```

### 3. Minimal block

```yaml
configurations:
  harfanglab:
    status: STAGING
    yara:
      signature: |
        rule Minimal {
          meta:
            id = "00000000-0000-4000-8003-000000000151"
            context = "file"
          condition:
            uint16(0) == 0x5A4D
        }
```

It sends the content verbatim, `global_state: alert`, both flags `false`, `hl_status: experimental`, and no override unless the rule sets `response.alert_severity`.

### 4. Block fields

| Key | Type | Required | Default | Allowed | Vendor property | Notes |
|-----|------|----------|---------|---------|-----------------|-------|
| `enabled` | boolean | no | `false` | | none | Activates the block for deploy |
| `name` | string | no | `""` | | `name` | Empty means the rule's name |
| `schema` | string | no | null | `platform::harfanglab::1.0` | none | |
| `status` | string | yes | | status names | by strategy | |
| `flags`, `contributors` | list of strings | no | null | | none | |
| `tenants` | list of strings | no | null | tenant names | none | |
| `maturity` | string | no | `Experimental` | `Stable`, `Testing`, `Experimental` | `hl_status` | |
| `confidence` | string | no | `Moderate` | `Weak`, `Moderate`, `Strong` | `rule_confidence_override` | Sent when set |
| `action` | string | no | `Alert` | `Alert`, `Alert & Block`, `Alert, Block & Quarantine` | `global_state`, `block_on_agent`, `quarantine_on_agent` | |
| `tags` | list of strings | no | null | | Sigma `tags`; YARA `tags` meta | |
| `sigma.logsource.category`, `.product` | string | `product` with `sigma` | | [catalogue](../specs/platforms/harfanglab-1.0.md#sigma-catalogue) | `content` | |
| `sigma.selections[].name`, `.field`, `.value` | string; value scalar or list | yes with `sigma` | | | `content` | |
| `sigma.selections[].modifiers` | list of strings | no | empty | [the 22](../specs/platforms/harfanglab-1.0.md#modifiers) | `content` | |
| `sigma.logsource.service`, `sigma.selections[].group` | string | no | null | [RFC 0043](0043-harfanglab-rule-block-corrections.md) | `content` | |
| `sigma.condition` | string | yes with `sigma` | | | `content` | |
| `sigma.false_positives` | list of strings | no | null | | `content` | |
| `yara.signature` | string | signature form | | YARA | `content`, verbatim | |
| `yara.meta.context`, `.os` | list; string | decomposed | | os: `Windows`, `MacOS`, `Linux` | `content` | |
| `yara.meta.arch`, `.score`, `.classification` | list; string; string | no | null | score: severity words | `content` | |
| `yara.strings`, `.condition` | string | decomposed | | | `content` | |
| `yara.imports` | list of strings | no | null | known modules | `content` | |

### 5. Validation

| Code | Source | Trigger | Failing example | Fixture |
|------|--------|---------|-----------------|---------|
| `harfanglab_rule_kind` | opentide | `sigma` and `yara` both set | both keys | `fixtures/invalid/rule-harfanglab-sigma-and-yara.yaml` |
| `harfanglab_yara_form` | opentide | `signature` with decomposed keys | both forms | `fixtures/invalid/rule-harfanglab-yara-both-forms.yaml` |
| `harfanglab_yara_section_header` | opentide | a header in `strings` or `condition` | `strings:` in `strings` | none here |
| `harfanglab_yara_import` | opentide | unknown module | `imports: [magic]` | none here |
| `harfanglab_yara_rule_name` | opentide | derived name is not a YARA identifier | a rule named `Condition` | none here |
| `yara_x_only_syntax`, `yara_meta_missing`, `harfanglab_yara_context` | YARA language, HarfangLab profile | [yara-1.0](../specs/languages/yara-1.0.md) | no `context` | `fixtures/languages/yara/` |
| `sigma_*` | Sigma language | [sigma-1.0](../specs/languages/sigma-1.0.md), `harfanglab` dialect | `count()` | `fixtures/languages/sigma/` |
| `compile_missing_field` | opentide | a kind with no source id | a YARA rule on `tenant-no-yara-source.toml` | `fixtures/platforms/harfanglab/tenant-no-yara-source.toml` |
| `harfanglab_source_id_deprecated` (warning) | opentide | `source_id` set | the deprecated key | `fixtures/platforms/harfanglab/tenant-deprecated-source-id.toml` |
| the other block codes of RFC 0043 | opentide | [RFC 0043](0043-harfanglab-rule-block-corrections.md) | its examples | `fixtures/invalid/rule-harfanglab-*` |
| `harfanglab_rule_adopted` (log) | opentide | one marked file in the source | | `lookup.json` |
| `harfanglab_rule_duplicated` | opentide | several marked files | | `lookup.json` |
| `harfanglab_rule_lookup_failed` | opentide | incomplete lookup | a page answering 500 | `lookup.json` |
| `external_id_in_rule` | opentide | a legacy key on the block | `rule_id` | `fixtures/deployment/` |
| `external_id_missing` (warning) | opentide | `DELETION` or `DISABLEMENT` finds no file | | `lookup.json` (`no_match`) |

### 6. Derived fields

`name` is the rule's name. The Sigma document and the decomposed YARA rule are assembled as [the spec](../specs/platforms/harfanglab-1.0.md#the-assembled-document) says; the signature is sent as written. `response.alert_severity` gives the Sigma `level`, the YARA score, and `rule_level_override`; an unset override is not sent. `global_state`, `block_on_agent` and `quarantine_on_agent` come from `action`, and are `disabled`, `false`, `false` under `DISABLEMENT`. `source_id` is the tenant's source of the rule's kind.

### 7. Request

| YAML or rule | Wire member |
|--------------|-------------|
| `metadata.uuid` | `id` |
| rule name | `name` |
| `yara.signature` or the assembled rule | `content` |
| tenant `yara_source_id` | `source_id` |
| `action` | `global_state`, `block_on_agent`, `quarantine_on_agent` |
| `maturity` | `hl_status` |
| `confidence` | `rule_confidence_override` |
| `response.alert_severity` | `rule_level_override` |

A YARA body sends no `enabled`, and no `overwrite` ([harfanglab-1.0](../specs/platforms/harfanglab-1.0.md#request-bodies)). The headers are the connector's authentication with `api_token`; no source read here documents their form. For the signature block above, on the rule `HarfangLab YARA complete` (severity `High`), on the [tenant](#8-tenant-setup) below, create:

```json
{
  "method": "POST",
  "url": "https://manager.example/api/data/threat_intelligence/YaraFile/",
  "body": {
    "id": "00000000-0000-4000-8003-000000000150",
    "name": "HarfangLab YARA complete",
    "content": "rule Loader_Stage1 {\n  meta:\n    id = \"00000000-0000-4000-8003-000000000150\"\n    context = \"file,memory\"\n  strings:\n    $cfg = { 43 46 47 21 [4-16] 00 01 }\n  condition:\n    $cfg\n}\n",
    "source_id": "66666666-7777-4888-9999-aaaaaaaaaaaa",
    "global_state": "block",
    "hl_status": "stable",
    "block_on_agent": true,
    "quarantine_on_agent": false,
    "rule_confidence_override": "strong",
    "rule_level_override": "high"
  }
}
```

Update, at the recorded id:

```json
{
  "method": "PUT",
  "url": "https://manager.example/api/data/threat_intelligence/YaraFile/yara-file-a1/",
  "body": {
    "id": "00000000-0000-4000-8003-000000000150",
    "name": "HarfangLab YARA complete",
    "content": "rule Loader_Stage1 {\n  meta:\n    id = \"00000000-0000-4000-8003-000000000150\"\n    context = \"file,memory\"\n  strings:\n    $cfg = { 43 46 47 21 [4-16] 00 01 }\n  condition:\n    $cfg\n}\n",
    "source_id": "66666666-7777-4888-9999-aaaaaaaaaaaa",
    "global_state": "block",
    "hl_status": "stable",
    "block_on_agent": true,
    "quarantine_on_agent": false,
    "rule_confidence_override": "strong",
    "rule_level_override": "high"
  }
}
```

`DISABLEMENT`, only for a file the tenant holds:

```json
{
  "method": "PUT",
  "url": "https://manager.example/api/data/threat_intelligence/YaraFile/yara-file-a1/",
  "body": {
    "id": "00000000-0000-4000-8003-000000000150",
    "name": "HarfangLab YARA complete",
    "content": "rule Loader_Stage1 {\n  meta:\n    id = \"00000000-0000-4000-8003-000000000150\"\n    context = \"file,memory\"\n  strings:\n    $cfg = { 43 46 47 21 [4-16] 00 01 }\n  condition:\n    $cfg\n}\n",
    "source_id": "66666666-7777-4888-9999-aaaaaaaaaaaa",
    "global_state": "disabled",
    "hl_status": "stable",
    "block_on_agent": false,
    "quarantine_on_agent": false,
    "rule_confidence_override": "strong",
    "rule_level_override": "high"
  }
}
```

Delete:

```json
{
  "method": "DELETE",
  "url": "https://manager.example/api/data/threat_intelligence/YaraFile/yara-file-a1/"
}
```

### 8. Tenant setup

```toml
[platform]
enabled = true
name = "HarfangLab"

[[tenants]]
name = "harfanglab-prod"
strategies = ["RELEASE"]
[tenants.setup]
ssl = true
url = "https://manager.example"
api_token = "$HARFANGLAB_API_TOKEN"
sigma_source_id = "11111111-2222-4333-8444-555555555555"
yara_source_id = "66666666-7777-4888-9999-aaaaaaaaaaaa"
```

| Key | Required | Meaning |
|-----|----------|---------|
| `url`, `api_token` | yes | The tenant and its token |
| `sigma_source_id` | for Sigma rules | `source_id` of a `SigmaRule` body |
| `yara_source_id` | for YARA rules | `source_id` of a `YaraFile` body, and the lookup's source |
| `source_id` | no | Deprecated fallback for a kind with no key |

Sign-in is the token. Roles are not documented by any source read here. This RFC adds no `opentide doctor --live` check.

### 9. Deploy lifecycle

| Status strategy | Sigma | YARA, file found | YARA, no file |
|-----------------|-------|------------------|---------------|
| `PREVIEW`, `RELEASE`, `UNIVERSAL` | `PUT` by uuid, `POST` after 404 | `PUT` at the id | `POST`; record the answer's `id` |
| `DISABLEMENT` | disabled, created if absent | `PUT` disabled, flags `false` | skipped, `external_id_missing`, no write |
| `DELETION` | `DELETE` by uuid | `DELETE` at the id; with no YARA source, none: fail, keep the binding | `external_id_missing`, no write; with no YARA source, fail |
| `INERT` | not deployed | not deployed | not deployed |

| Vendor answer | Result |
|---------------|--------|
| A recorded id answers 404 with a string `detail` (`PUT`, `GET`, `DELETE`) | The complete listing is read. It holds the id in any source, or the tenant has no YARA source: fail, keep the binding. Otherwise row 3b; only a deploy strategy creates |
| Any other 404, a page or an empty answer | The rule fails |
| A create answers no `id` | The rule fails; nothing is recorded; the next lookup finds the file by its marker |
| Several candidates, or an incomplete lookup | The rule fails with no write |

```mermaid
flowchart TD
  A[YARA rule on a tenant] -- DELETION, no YARA source --> F
  A --> B{binding?}
  B -- yes --> C[write at the recorded id]
  C -- 404 with detail --> L
  B -- no --> L[list every YaraFile]
  L -- incomplete, several, or the recorded id still listed --> F[fail, no write]
  L -- one --> U[adopt: update, disable or delete; record the id]
  L -- none --> N{strategy}
  N -- deploy --> P[POST; record the id answered]
  N -- disable or delete --> S[skip, external_id_missing]
```

Retries, rate limits and the retry policy are the connector's common ones; this RFC adds none. The plan and the dry run make no vendor call and show `adopt` for a YARA rule with no binding; `--json` carries the plan action `adopt`, and the outcome reports `created` or `adopted`. `--prune` retires a YARA file by its binding, or, for a deleted rule file with none, by the lookup; a file that carries no marker is reported as not found, never as already gone.

Deploy verification ([RFC 0034](0034-deploy-verification.md)) is unchanged, its 30 s window included; it reads a YARA file by its id and compares with the final newlines of `content` ignored.

### 10. Pull-request staging

As [RFC 0041](0041-pull-request-staging.md). **Marker:** meta `id = "<uuid>"` in `content`. **Listing:** `GET .../YaraFile/`, unfiltered, every page, cap 1000, once per tenant per run; a candidate also holds the tenant's YARA source. **Inflight id record:** a pull or merge request run writes the tenant's id under `platforms.harfanglab.<tenant>`; a Sigma rule records its uuid. **Retire:** `retire-staging` sends `DELETE .../YaraFile/{recorded id}/` (or `SigmaRule/{uuid}/`) after the ownership check against `sigma_source_id` or `yara_source_id` and the marker. A signature without the marker is covered by the record only.

### 11. Query validation

Unchanged: offline YARA and Sigma checks; `--live` is `supported: false`.

### 12. Drift

A read-only run uses the binding or the lookup's one candidate and writes nothing. No candidate is `missing` (`in_sync` when expected disabled or removed); several, or an incomplete lookup, is `unreadable`. Members are compared per kind, a YARA file's `enabled` excluded; `content` ignores final newlines (U+000A only, no CRLF normalisation); only `rule_confidence_override` and `rule_level_override` may be left out of a body without counting.

### 13. Fixtures

| Fixture | Proves | Test |
|---------|--------|------|
| `harfanglab-sigma-groups.yaml`, `harfanglab-yara-multi-os.yaml`, `harfanglab/complete-yara-signature.yaml`, `harfanglab/minimal.yaml` | The blocks shown here | `scripts/test_platform_harfanglab.py` |
| `harfanglab/yara-signature.*.api.json` | The requests | the same |
| `harfanglab/tenant*.toml` | A source per kind, one missing, the deprecated key | the same |
| `harfanglab/lookup.json` | No match, one, several, another source, and the incomplete cases | the same |
| `fixtures/drift/harfanglab/` | The comparison rules | `scripts/test_rfc_0024.py` (shape) |
| `fixtures/deployment/valid/` | A `harfanglab` shard binding | `scripts/test_deployment_state_fixtures.py` |

The paths are under `fixtures/platforms/` unless written in full. There is no drift fixture for a lookup: a drift case holds a held body and its differences only.

### 14. Upgrade

**Breaking.** A rule of a kind with no source id now fails `compile_missing_field` (a `DELETION` never does); before, it was sent with `source_id: null`.

1. Set `sigma_source_id` and `yara_source_id` on every HarfangLab tenant and remove `source_id`. A configuration with `source_id` alone keeps deploying, with a warning.
2. In a signature-form block, add `id = "<metadata.uuid>"` to the `meta` of a rule, so the file can be found without state.
3. Deploy. A file an earlier deploy created is found by its marker and its id recorded; commit the shard. A signature deployed before without the marker is not found: the next deploy creates a second file, and the old one is removed by hand. So is a file that carries the marker in another source, or in none (`source_id` null): it is not a candidate, so it is duplicated (a new one is created in the configured source), and the old one is removed by hand.
4. A Sigma rule needs nothing.

There is no tooling beyond the warning and the error.

## Drawbacks

- A YARA rule with no binding costs a list of every file of the tenant, `content` included.
- YARA becomes state-backed, with a shard to commit.
- A signature without the marker is only as safe as its shard or record.
- A configuration with no source stops deploying.
- **Risk:** if the list returns no `content` or `source_id`, every lookup is incomplete and no YARA file can be created until the spec changes. The failure is loud and writes nothing.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| Build the id as `<source_id>-<name>` | Vendor behaviour nothing documents, and a rename breaks it |
| Find the file by source and name | A name is never a marker ([RFC 0041](0041-pull-request-staging.md)); a rename would orphan the file |
| Filter the list on the server | An unknown parameter is ignored, so one unrelated file could look like a match |
| Fail on a 404 at the recorded id | A file deleted on the tenant would block its rule; row 3b already settles it |
| Keep sending no source | The write is answered 404 where the source is of the wrong kind, and the lookup needs a source to count against |
| Two `manual = true` tenants, one per kind | Splits one tenant into two |

## Unresolved questions

1. **Does the list return `content` and `source_id`?** Position: required; otherwise the lookup is incomplete. If it does not, a follow-up reads each file.
2. **How the list pages.** Position: the Django REST framework form; a shortfall against the total fails.
3. **Where the create answer holds the file's `id`.** Position: its `id`; none fails the rule.
4. **`enabled` and the agent flags on a YARA file.** Position: documentation-derived; send the flags, not `enabled`.
5. **The final newline of a YARA `content`.** Observed stripped (#4208) with no kind named. Position: ignored on both kinds.
6. **A `PUT` whose body `id` differs from the addressed file.** Position: the body carries the uuid, as before.
7. **A signature without the marker.** Position: deployed and recorded, never adopted, as [RFC 0041](0041-pull-request-staging.md) treats a Sysdig tuning. Requiring the marker would be a second breaking change.

## Test plan

With a HarfangLab 6.3 tenant holding one Sigma and one YARA source:

1. List `YaraFile/` with more files than one page; record the members and paging (questions 1, 2).
2. Create a YARA file; record the answer and the id (3); rerun with the shard deleted and confirm `harfanglab_rule_adopted`.
3. Deploy each action, then `DISABLEMENT`; read the flags and `enabled` back (4).
4. Read each `content` back for its final newline (5); `PUT` with the uuid as body `id` (6).
5. Rename the rule, deploy; delete the rule file with `--prune`; confirm the tenant holds no copy.
6. Open a pull request that creates a YARA rule, close it unmerged, and confirm `retire-staging` removes the file.

## References

- opentide issues [#4194](https://github.com/opentidehq/opentide/issues/4194), [#4207](https://github.com/opentidehq/opentide/issues/4207), [#4208](https://github.com/opentidehq/opentide/issues/4208), [#4209](https://github.com/opentidehq/opentide/issues/4209), epic [#4227](https://github.com/opentidehq/opentide/issues/4227)
- [RFC 0010](0010-deployment-external-ids.md), [RFC 0024](0024-drift-detection.md), [RFC 0034](0034-deploy-verification.md), [RFC 0041](0041-pull-request-staging.md)
