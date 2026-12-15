---
spec: platform-harfanglab
version: "1.9"
schema_id: platform::harfanglab::1.0
status: normative
supersedes: null
---

# HarfangLab (`platform::harfanglab::1.0`)

## Summary

`configurations.harfanglab` is a HarfangLab detection rule of one kind: a Sigma behavioural rule **or** a YARA scan rule, never both. There is no query validator. The HarfangLab rule id is the Tide rule's `metadata.uuid` for both kinds.

A YARA block is written either as a whole YARA text (`yara.signature`, a [`YaraSignature`](../languages/yara-1.0.md#yarasignature)) or in the decomposed form (`meta`, `strings`, `condition`, `imports`) that deploy assembles into one rule. Both are checked offline against the [YARA language](../languages/yara-1.0.md) under the [HarfangLab profile](#yara-profile).

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

- Static validation MUST NOT require `sigma` or `yara`. `maturity`, `confidence`, and `action` have defaults, so a block with only the shared fields validates.
- A block MUST NOT carry both `sigma` and `yara` (`harfanglab_rule_kind`). A Sigma detection and a YARA file for the same threat are two opentide rules.
- Deploy MUST fail unless `sigma` or `yara` is present.
- A `sigma` object MUST include `logsource.category`, `logsource.product`, `selections`, and `condition` for static validation. Each selection MUST include `name`, `field`, and `value`. The HarfangLab loader supplies an empty `selections` list when that key is omitted, so registry load accepts a Sigma block the validator rejects.
- A `yara` object MUST use exactly one form. The **signature** form sets `signature` and none of `meta`, `strings`, `condition`, `imports` (`harfanglab_yara_form`). The **decomposed** form MUST include `meta.context`, `meta.os`, `strings`, and `condition`.
- A block MUST satisfy every [constraint](#constraints), reported with its code.
- `yara.signature`, and the rule the decomposed form assembles, MUST be checked against the [YARA language](../languages/yara-1.0.md) under the [HarfangLab profile](#yara-profile). Its errors fail static validation; its warnings do not.
- `action` SHOULD be `Alert`, `Alert & Block`, or `Alert, Block & Quarantine`. Any other string deploys as `alert`.
- `maturity` SHOULD be `Stable`, `Testing`, or `Experimental`. Any other string deploys as `experimental`.
- `confidence` SHOULD be `Weak`, `Moderate`, or `Strong`. Any other string deploys as `moderate`.
- Legacy external-id keys are invalid. `rule_id_bundle`, `rule_id`, and `rule_id::<tenant>` fail `external_id_in_rule`. Migration removes them as `external_id_unused`; HarfangLab continues to address Sigma and YARA rules by `metadata.uuid`.

## Definition

### Block

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `maturity` | string | optional | `Experimental` | Rule maturity. Mapped to HarfangLab `hl_status`. |
| `confidence` | string | optional | `Moderate` | Analyst confidence. Mapped to `rule_confidence_override`. |
| `action` | string | optional | `Alert` | What the agent does on a match. Mapped to `global_state`. |
| `tags` | list[string] | optional | null | Sigma tags, and the YARA `tags` meta line of the decomposed form. |
| `sigma` | [HarfangLabSigma](#sigma-harfanglabsigma) | optional | null | Behavioural rule. Not with `yara`. |
| `yara` | [HarfangLabYara](#yara-harfanglabyara) | optional | null | File or memory scan rule. Not with `sigma`. |

### Action, maturity, and confidence

| `action` | `global_state` | Agent |
|----------|----------------|-------|
| `Alert` | `alert` | alert only |
| `Alert & Block` | `block` | block |
| `Alert, Block & Quarantine` | `quarantine` | quarantine |
| any other | `alert` | alert only |

On a Sigma deploy, `DISABLEMENT` forces `global_state` to `disabled` and sets the rule disabled, regardless of `action`. A YARA deploy does not consult the status strategy when it builds `global_state`; the action table above still applies.

| `maturity` | `hl_status` |
|------------|-------------|
| `Stable` | `stable` |
| `Testing` | `testing` |
| `Experimental` | `experimental` |
| any other | `experimental` |

| `confidence` | override |
|--------------|----------|
| `Weak` | `weak` |
| `Moderate` | `moderate` |
| `Strong` | `strong` |
| any other | `moderate` |

Sigma `level` and the YARA score come from `response.alert_severity`, not from these three fields:

| `response.alert_severity` | Sigma level | YARA score |
|---------------------------|-------------|------------|
| `Informational` | `informational` | 10 |
| `Low` | `low` | 30 |
| `Medium` | `medium` | 50 |
| `High` | `high` | 70 |
| `Critical` | `critical` | 90 |
| missing or unknown | `medium` | 50 |

### `sigma` (HarfangLabSigma)

Deploy builds a Sigma YAML document. The title is the Tide rule `name`, the id is `metadata.uuid`, and the author is `metadata.author`.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `logsource.category` | string | yes | Sigma logsource category (`process_creation`). |
| `logsource.product` | string | yes | Sigma logsource product (`windows`). |
| `selections` | list[Selection] | yes | Named selections. |
| `condition` | string | yes | Sigma condition expression (`selection`, `selection1 and selection2`). |
| `false_positives` | list[string] | optional | Sigma false-positive notes. |

`selections[]`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | Selection name used by `condition`. |
| `field` | string | yes | Event field (`Image`, `CommandLine`). |
| `value` | string \| number \| boolean \| list of those | yes | Match value. A list is a Sigma list. |
| `modifiers` | list[string] | optional | Sigma modifiers (`contains`, `endswith`). Empty when omitted. |

### `yara` (HarfangLabYara)

A `yara` object takes one of two forms.

**Signature form.** A [`YaraSignature`](../languages/yara-1.0.md#yarasignature):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `signature` | string | yes | A whole YARA text: imports, then one or more YARA rules, written out in the block. Deploy sends it as the YaraFile `content`, verbatim. |

The author writes every meta line, `context` included. Deploy adds and rewrites nothing.

**Decomposed form.** Deploy builds one YARA rule. The rule name is the Tide rule `name` lowercased, with non-alphanumeric characters turned into `_`, and prefixed with `rule_` when it would start with a digit. Meta `id` is `metadata.uuid`.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `meta` | [YaraMeta](#yarameta) | yes | Scan context, OS, and optional score override. |
| `strings` | string | yes | YARA string section body, one definition per line, without the `strings:` header. |
| `condition` | string | yes | YARA condition body, without the `condition:` header. |
| `imports` | list[string] | optional | YARA modules (`pe`, `elf`). Each becomes `import "<module>"`. |

#### `yara.meta`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `context` | list[string] | yes | Scan contexts. The value `file` is rewritten from `os`: `Windows` → `file.pe`, `MacOS` → `file.macho`, `Linux` → `file.elf`. Other context values are kept. |
| `os` | string | yes | `Windows`, `MacOS`, or `Linux`. Also written to meta `os`. |
| `arch` | list[string] | optional | Architectures, joined with commas. |
| `score` | string | optional | `Informational`, `Low`, `Medium`, `High`, or `Critical`. A known value overrides the score taken from `response.alert_severity`. An unknown value falls back to that severity, then to 50. |
| `classification` | string | optional | Free-form classification written to meta. |

Author meta uses `metadata.author`, then `metadata.organisation.name`. `metadata.created` and `metadata.modified` are written when set. Public references are joined into meta `references`.

The language server checks the decomposed form as the rule deploy assembles it, byte for byte: the `import` lines, the derived rule name, every generated meta line with deploy's escaping (including the fields deploy writes unescaped), and the two bodies. Each diagnostic maps back to the authored field it comes from: `strings`, `condition`, `imports`, `meta`, `tags`, a rule field such as `name` or `references`, or the `yara` key when no authored field applies. A diagnostic is never dropped because its position falls in generated text.

### Constraints

Static validation MUST reject a block that breaks any of these, and report the code:

| Code | Constraint |
|------|------------|
| `harfanglab_rule_kind` | `sigma` and `yara` are not both set. |
| `harfanglab_yara_form` | A `yara` object sets `signature`, or the decomposed keys, not both. |
| `harfanglab_yara_section_header` | Decomposed form: `strings` and `condition` contain no `strings:`, `condition:`, or `rule` header. Deploy writes the headers. |
| `harfanglab_yara_import` | Decomposed form: each `imports` entry is a module the [YARA language](../languages/yara-1.0.md#modules) knows. |
| `harfanglab_yara_rule_name` | Decomposed form: the YARA rule name deploy derives from the rule `name` is not a YARA keyword, keeps only ASCII letters, digits, and `_`, and is at most 128 characters. A name such as `Condition` derives `condition`, `Détection` keeps `é`, and a 140-character name derives a 140-character identifier. YARA-X refuses the first two; the 128-character bound is kept so that the derived name stays one libyara takes too. |

### YARA profile

The [HarfangLab profile](../languages/yara-1.0.md#platform-profiles) of the YARA language: `yara_x_syntax: refused`, UTF-8, no size limit, one or more YARA rules per `signature`, and confirmed modules `pe`, `elf`, `math`, `hash`, and `time`.

While `yara_x_syntax` is `refused`, [YARA-X-only syntax](../languages/yara-1.0.md#yara-x-only-syntax) in `yara.signature` or the rule the decomposed form assembles is the error `yara_x_only_syntax`. HarfangLab does not document its YARA engine. The profile moves to `allowed` once a live deploy confirms HarfangLab takes that syntax ([RFC 0020](../../rfcs/0020-yara-x-reference-language.md)). Every other YARA error is YARA-X's, under every profile.

Every non-private rule of a `signature` SHOULD set meta `context`. A missing `context` is `yara_meta_missing`. A value that is not a comma-joined list, without blanks, of `file`, `memory`, `file.pe`, `file.elf`, and `file.macho` is the `harfanglab_yara_context` [advisory](../validation.md#platform-advisories). `file`, `memory`, and `file,memory` are the values HarfangLab's published rules use. `file.pe`, `file.elf`, and `file.macho` are the values the decomposed form's `os` rewrite writes, alone or with others (`file.pe,memory`). The advisory applies to the decomposed form too, on the `context` deploy writes. A present `context` that is not a string is the advisory, not `yara_meta_missing`. No HarfangLab document defines the key ([RFC 0015](../../rfcs/0015-yara-language.md#harfanglab-yara)).

### Deploy

| Block status strategy | HarfangLab result |
|-----------------------|-------------------|
| `DISABLEMENT` | Sigma rule disabled (`global_state: disabled`, `enabled: false`). A YARA rule is still created or updated with the `action` mapping. |
| `DELETION` | The Sigma or YARA rule deleted by `metadata.uuid`. |
| any other | Create or update by `metadata.uuid`. |

Both kinds are addressed at `<endpoint><uuid>/`, the uuid one path segment: an update is a `PUT` there, a delete a `DELETE` there (a 404 whose JSON has a string `detail` is `skipped`, already gone, as [deployment](../deployment.md) says; any other 404, a page or an empty answer, fails the rule; a route 404 that carries `detail` cannot be told apart and reads `skipped` too), and a `PUT` the tenant answers 404 is followed by a `POST` to `<endpoint>` whose body carries the uuid as `id`. A YARA file is therefore created under the id its update and delete use ([opentide#3574](https://github.com/opentidehq/opentide/issues/3574)).

The tenant `source_id` is sent with the rule. A HarfangLab tenant takes both kinds of rule: the block's `sigma` or `yara` key alone selects the compiler and the HarfangLab endpoint (`SigmaRule` or `YaraFile`), for create, update, and delete. A tenant configuration carries no rule kind; an implementation MUST NOT skip or fail a rule because of a tenant setting about its kind.

A YARA rule's `content` is `yara.signature` in the signature form, verbatim, and the assembled rule in the decomposed form. Every other part of the YARA deploy is the same for both forms: endpoint, payload fields, name, identity, and the status strategy table above.

### Query validation

| Check | HarfangLab |
|-------|------------|
| `opentide validate` (offline, analysis engine) | YARA: `yara.signature`, and the rule the decomposed form assembles, under the [YARA language](../languages/yara-1.0.md). Sigma: not checked. |
| `opentide validate query` (offline) | yes: the same YARA check, and a `.yar` or `.yara` file under the `harfanglab` profile |
| `opentide validate query --live` | no (`supported: false`) |

### Drift read-back

How [drift](../drift.md) reads a rule back. It only reads.

- **Endpoint.** `GET {url}/api/data/threat_intelligence/SigmaRule/{uuid}/` or `YaraFile/{uuid}/`.
- **Answer.** A JSON object, the written members under the write's names. A YARA file is expected as its dry-run body has it.
- **Not found.** A `404` with a JSON `detail` is `missing`. A route `404` answers the same way, so a wrong route reads every rule `missing`; that is never in sync, since a HarfangLab disable of an absent rule creates it. Any other `404` is `not_reached`.
- **Unverified.** The read member names; whether `YaraFile` answers `enabled`, `block_on_agent` and `quarantine_on_agent` (if so, every YARA file reads `drifted` until this spec decides); the members HarfangLab writes (`id`, `creation_date`, `last_update`, `hits`, `rule_level`); the form of `source_id`.

The fixtures of this read-back are synthetic: no recorded HarfangLab answer exists, and the read-back is implemented but not qualified (the platform's `drift` capability stays `no`).

## Relationships

- [platforms](index.md) — shared fields, no query validation, external ids
- [yara-1.0](../languages/yara-1.0.md) — the YARA language, `YaraSignature`, and the HarfangLab profile
- [deployment-state.md](../deployment-state.md) — `external_id_unused` in migration; HarfangLab has no shard entry
- [rule-1.0.md](../objects/rule-1.0.md) — `response.alert_severity` feeds level and score
- [metadata.md](../metadata.md) — uuid, author, organisation, dates

## Defaults & overrides

| Field | Default |
|-------|---------|
| `maturity` | `Experimental` |
| `confidence` | `Moderate` |
| `action` | `Alert` |
| Sigma level / YARA score | from `response.alert_severity`, else medium / 50 |
| Rule id | `metadata.uuid` |

## Examples

Sigma:

```yaml
configurations:
  harfanglab:
    enabled: true
    schema: platform::harfanglab::1.0
    status: STAGING
    maturity: Testing
    confidence: Strong
    action: Alert
    tags: [attack.execution, attack.t1059]
    sigma:
      logsource:
        category: process_creation
        product: windows
      selections:
        - name: selection
          field: Image
          value: cmd.exe
          modifiers: [endswith]
      condition: selection
      false_positives:
        - Administrative scripts
```

YARA:

```yaml
configurations:
  harfanglab:
    schema: platform::harfanglab::1.0
    action: "Alert & Block"
    yara:
      meta:
        context: [file]
        os: Windows
        arch: [x86, x64]
        classification: trojan
      imports: [pe]
      strings: |
        $a = "cmd.exe" ascii
      condition: |
        $a
```

YARA, signature form:

```yaml
configurations:
  harfanglab:
    schema: platform::harfanglab::1.0
    action: "Alert & Block"
    yara:
      signature: |
        import "pe"

        rule Loader_Stage1 {
          meta:
            context = "file,memory"
          strings:
            $cfg = { 43 46 47 21 [4-16] 00 01 }
          condition:
            pe.number_of_sections > 3 and $cfg
        }
```

Fixtures: [fixtures/platforms/harfanglab-sigma.yaml](../../fixtures/platforms/harfanglab-sigma.yaml), [fixtures/platforms/harfanglab-yara.yaml](../../fixtures/platforms/harfanglab-yara.yaml), [fixtures/platforms/harfanglab-yara-signature.yaml](../../fixtures/platforms/harfanglab-yara-signature.yaml); invalid: [rule-harfanglab-sigma-and-yara.yaml](../../fixtures/invalid/rule-harfanglab-sigma-and-yara.yaml), [rule-harfanglab-yara-both-forms.yaml](../../fixtures/invalid/rule-harfanglab-yara-both-forms.yaml).

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-09-30 | Initial field contract from the HarfangLab configuration model and deployer. |
| 1.1 | 2026-10-16 | `rule_id_bundle` is removed. Legacy external-id keys fail `external_id_in_rule`, and migration removes them as `external_id_unused` ([RFC 0010](../../rfcs/0010-deployment-external-ids.md)). Identity stays `metadata.uuid`. Schema id unchanged. |
| 1.2 | 2026-11-10 | `yara.signature`: a whole YARA text (`YaraSignature`), deployed as the YaraFile `content` verbatim, beside the decomposed form. A block is one kind: `sigma` and `yara` together fail `harfanglab_rule_kind`, replacing "deploy MUST publish `sigma`". New constraint codes and the HarfangLab YARA profile; YARA is checked offline against [yara-1.0](../languages/yara-1.0.md) ([RFC 0015](../../rfcs/0015-yara-language.md)). The YARA deployer is otherwise unchanged. Schema id unchanged. |
| 1.3 | 2026-11-10 | Clarifications from the first implementation review: the decomposed form is checked exactly as deploy assembles it, every diagnostic mapped to an authored field and none dropped; `harfanglab_yara_rule_name` also covers a derived name over 128 characters; `harfanglab_yara_context` accepts any comma-joined list of `file`, `memory`, `file.pe`, `file.elf`, `file.macho`, applies to the decomposed form, and covers a non-string `context`. Schema id unchanged. |
| 1.4 | 2026-11-10 | Query validation: `opentide validate query` checks YARA offline, `.yar`/`.yara` files included; `--live` stays `supported: false` ([validation 1.9](../validation.md#query-validation)). Schema id unchanged. |
| 1.5 | 2026-11-16 | YARA profile: `yara_x_syntax: refused` replaces dialect `libyara4`, so YARA-X-only syntax is `yara_x_only_syntax`; the YARA language is YARA-X 1.x ([yara-1.0](../languages/yara-1.0.md) 1.6, [RFC 0020](../../rfcs/0020-yara-x-reference-language.md)). `harfanglab_yara_import` follows the new module set (`crx` and `zip` known, `magic` not). `harfanglab_yara_rule_name` is unchanged. Schema id unchanged. |
| 1.6 | 2026-11-18 | A tenant takes both Sigma and YARA rules: the block's `sigma` or `yara` key selects the endpoint, and the tenant `type` setting (`Sigma` or `YARA`) is removed. Schema id unchanged. |
| 1.7 | 2026-12-13 | The write addresses, stated: both kinds are `PUT` and `DELETE` at `<endpoint><uuid>/`, and a `PUT` answered 404 is a `POST` with the uuid as `id`. A YARA file was posted with no id and could not be updated or deleted by `metadata.uuid` ([opentide#3574](https://github.com/opentidehq/opentide/issues/3574), [RFC 0024](../../rfcs/0024-drift-detection.md) §11.2). A file an earlier deploy created under an id HarfangLab chose is created again under the uuid. Schema id unchanged. |
| 1.8 | 2026-12-13 | Drift read-back: the endpoints for both kinds, the answer, the not-found signal (a route `404` reads `missing` too), and a YARA file expected as its dry-run body has it ([drift](../drift.md) 1.4). Unverified: read member names, whether `YaraFile` answers `enabled`, `block_on_agent` and `quarantine_on_agent`, server-written members, the `source_id` form. Fixtures synthetic. Schema id unchanged. |
| 1.9 | 2026-12-15 | A `DELETE` answered with a 404 whose JSON has a string `detail` is `skipped`, already gone; any other 404 fails the rule. HarfangLab failed the rule on every redeploy of a deletion already applied ([opentide#3844](https://github.com/opentidehq/opentide/pull/3844)). Schema id unchanged. |
