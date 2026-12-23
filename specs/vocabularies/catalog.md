---
spec: vocabulary-catalog
version: "1.1"
schema_id: null
status: normative
supersedes: null
---

# Vocabulary catalog

## Summary

Index of canonical vocabulary files bundled with opentide. Each file lives in `vocabularies/` and is referenced by field path in object specs and metaschema `tide.vocab` keywords.

## Requirements

- The set of bundled vocabularies MUST match the files in `vocabularies/` at release time.
- Adding or removing a vocabulary MUST update this catalog and [CHANGELOG.md](../../CHANGELOG.md) via RFC.
- Each entry MUST validate per [format.md](format.md).
- The table MUST list exactly the files in `vocabularies/`, each with its own `name` and `field`, and the total MUST be their number. `scripts/validate.py` fails when it does not.
- A [deprecated](format.md#deprecated-vocabularies) vocabulary stays listed, with `(deprecated, sunset YYYY-MM-DD)` after its name.

## Definition

| File | Name | Field |
|------|------|-------|
| `actors.vocab.toml` | Threat Actors | `actors` |
| `alert_severity.vocab.toml` | Alert Severity | `alert_severity` |
| `att&ck.vocab.toml` | MITRE ATT&CK | `att&ck` |
| `att&ck.groups.vocab.toml` | MITRE ATT&CK Groups | `att&ck.groups` |
| `chaining_relations.vocab.toml` | Vector Chaining Relationship | `chaining_relations` |
| `collection.vocab.toml` | Data Collection | `collection` |
| `criticality.vocab.toml` | Criticality | `criticality` |
| `datasources.vocab.toml` | MITRE ATT&CK Data Sources | `datasources` |
| `detection.composition.vocab.toml` | Detection Composition Strategy | `detection.composition` |
| `detection.methodology.vocab.toml` | Detection Methodology | `detection.methodology` |
| `detection.types.vocab.toml` | Detection Types | `detection.types` |
| `efforts.vocab.toml` | NIST 800-61 Recoverability Efforts (no field pins it; `objective.signals[].effort` is an integer score) | `efforts` |
| `feasibility.vocab.toml` | Difficulty to Detect | `feasibility` |
| `impact.vocab.toml` | Impact | `impact` |
| `killchain.vocab.toml` | Unified Kill Chain | `killchain` |
| `level.vocab.toml` | Threat Level to Organization | `level` |
| `leverage.vocab.toml` | Leverage | `leverage` |
| `maturity.vocab.toml` | Detection Maturity Level (DML-8) | `maturity` |
| `mitigations.vocab.toml` | MITRE ATT&CK Mitigations | `mitigations` |
| `objectives.vocab.toml` | Strategic Objectives | `objectives` |
| `pap.vocab.toml` | Permissible Action Protocol | `pap` |
| `resources.vocab.toml` | Adversary Resource Level | `resources` |
| `rsit.vocab.toml` | Reference Security Incident Classification Taxonomy | `rsit` |
| `scheduling.vocab.toml` | Rule Scheduling | `scheduling` |
| `sectors.vocab.toml` | Victim Industry Sector | `sectors` |
| `severity.vocab.toml` | Threat Severity | `severity` |
| `signal.entities.vocab.toml` | Signal Entities | `signal.entities` |
| `sophistication.vocab.toml` | Adversary Sophistication | `sophistication` |
| `surface.vocab.toml` | Threat Surface | `surface` |
| `tier.vocab.toml` | Threat Actor Tier | `tier` |
| `tlp.vocab.toml` | Traffic Light Protocol | `tlp` |
| `viability.vocab.toml` | Vector Viability | `viability` |
| `violation.vocab.toml` | Policy, mandate or governance violations | `violation` |

**Total:** 33 vocabulary files.

[`vocabularies/index.json`](../../vocabularies/index.json) is the machine-readable form, with each vocabulary's scoping, stages, contracts and counts ([format.md](format.md#vocabulary-index)).

## Relationships

- [format.md](format.md) — TOML structure and sync interface
- Object specs — reference vocabularies by field name
- [metaschema-keywords.md](../metaschema-keywords.md) — `tide.vocab` binding

## Defaults & overrides

Vocabularies are not client-overridable. See [configuration.md](../configuration.md).

## Examples

```toml
# vocabularies/tlp.vocab.toml (excerpt)
name = "Traffic Light Protocol"
field = "tlp"
[[keys]]
id = "TLP:CLEAR"
name = "clear"
```

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.1 | 2026-12-23 | CI holds the table and the total to `vocabularies/`; deprecated vocabularies stay listed and are marked ([RFC 0009](../../rfcs/0009-machine-readable-vocabulary-contract.md)). |
| 1.0 | 2026-06-25 | Initial catalog — 36 vocabularies from opentide bundle |
