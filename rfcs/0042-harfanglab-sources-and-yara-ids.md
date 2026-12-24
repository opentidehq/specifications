# RFC 0042: HarfangLab source ids per kind, and YARA files adopted by marker

- **RFC:** 0042
- **Title:** HarfangLab source ids per kind, and YARA files adopted by marker
- **Author:** opentide maintainers
- **Status:** superseded
- **Created:** 2026-12-21
- **Superseded:** 2026-12-24, by the spec it changed, [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md). It was a [spec update, not an RFC](../GOVERNANCE.md#when-a-change-needs-an-rfc): it fixes how one platform is deployed. The change itself is in force and nothing in it is withdrawn.
- **Full text:** [as proposed](https://github.com/opentidehq/specifications/blob/ce4f01c31f2d9c7c16ae7ebb31178029add4e67f/rfcs/0042-harfanglab-sources-and-yara-ids.md)
- **Issue:** [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227)

## Summary

A HarfangLab tenant names one source id for Sigma rules and one for YARA files, and a YARA file is found by the marker in its text and addressed by the id the tenant gave it. The number stays taken, and this page stays so that links to it work.

## Where it is specified

| Subject | Normative text |
|---------|----------------|
| `sigma_source_id`, `yara_source_id`, the deprecated `source_id` | [Tenant setup](../specs/platforms/harfanglab-1.0.md#tenant-setup) |
| Marker, listing, recorded id, what a 404 proves | [YARA files](../specs/platforms/harfanglab-1.0.md#yara-files), [adoption](../specs/deployment-state.md#adoption) |
| Request bodies | [Request bodies](../specs/platforms/harfanglab-1.0.md#request-bodies) |
| Pull-request staging | [Pull-request staging](../specs/platforms/harfanglab-1.0.md#pull-request-staging) |
| What drift compares | [Drift read-back](../specs/platforms/harfanglab-1.0.md#drift-read-back) |

The versions that made the change are 1.16 and 1.18 in the spec's [History](../specs/platforms/harfanglab-1.0.md#history). Later versions corrected it from a live tenant, so the full text above is out of date where the two differ.

## Alternatives

Kept from the proposal, because the spec does not repeat them:

- **Building the id from the source id and the name:** nothing documents that form.
- **Finding a file by its name:** a rename would lose the file.
- **Filtering the list on the server:** a parameter the server does not know may be ignored, and then an unrelated file could look like a match.
