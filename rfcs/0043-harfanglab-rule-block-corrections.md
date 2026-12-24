# RFC 0043: HarfangLab 6.3 rule block corrections

- **RFC:** 0043
- **Title:** HarfangLab 6.3 rule block corrections: OR groups, event log services, null and number values, rule name length, structured YARA on several systems, and blocking only when stable
- **Author:** opentide maintainers
- **Status:** superseded
- **Created:** 2026-12-22
- **Superseded:** 2026-12-24, by the spec it changed, [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md). It was a [spec update, not an RFC](../GOVERNANCE.md#when-a-change-needs-an-rfc): it corrects one platform's block against a real tenant. The change itself is in force and nothing in it is withdrawn.
- **Full text:** [as proposed](https://github.com/opentidehq/specifications/blob/ce4f01c31f2d9c7c16ae7ebb31178029add4e67f/rfcs/0043-harfanglab-rule-block-corrections.md)
- **Issue:** [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)

## Summary

The HarfangLab block was written from documentation. A HarfangLab 6.3.25 tenant and the rules HarfangLab ships contradicted it in six places, and the spec was corrected. The number stays taken, and this page stays so that links to it work.

## Where it is specified

| Subject | Normative text |
|---------|----------------|
| OR groups (`group`), `null` and number values | [`sigma`](../specs/platforms/harfanglab-1.0.md#sigma-harfanglabsigma), [the assembled document](../specs/platforms/harfanglab-1.0.md#the-assembled-document) |
| Event log services and fields | [Services](../specs/platforms/harfanglab-1.0.md#services), [event data fields](../specs/platforms/harfanglab-1.0.md#event-data-fields), [sigma-1.0](../specs/languages/sigma-1.0.md) |
| Rule name length | [Requirements](../specs/platforms/harfanglab-1.0.md#requirements), [constraints](../specs/platforms/harfanglab-1.0.md#constraints) |
| A refused block fails the dry run too | [Constraints](../specs/platforms/harfanglab-1.0.md#constraints) |
| Several systems, integer score, optional `strings` | [`yara.meta`](../specs/platforms/harfanglab-1.0.md#yarameta) |
| Blocking only when stable | [Action, maturity, and confidence](../specs/platforms/harfanglab-1.0.md#action-maturity-and-confidence), [advisories](../specs/platforms/harfanglab-1.0.md#advisories) |

The version that made the change is 1.14 in the spec's [History](../specs/platforms/harfanglab-1.0.md#history). Later versions corrected it from a live tenant, so the full text above is out of date where the two differ.

## Alternatives

Kept from the proposal, because the spec does not repeat them:

- **A raw Sigma document in the block, sent as written:** it loses the diagnostics and the editor support of each field. It could still be added later.
- **A nested list of maps instead of `group`:** each selection would have two shapes to read and report on.
- **`Critical` scored 100 instead of 90:** HarfangLab's own critical YARA files use 100, but changing the table would change the score of every deployed rule. An author writes `score: 100` to get it.
