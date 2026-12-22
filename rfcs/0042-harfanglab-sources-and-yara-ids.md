# RFC 0042: HarfangLab source ids per kind, and a drift comparison per kind

- **RFC:** 0042
- **Title:** HarfangLab source ids per kind, and a drift comparison per kind
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-21
- **Normative text:** [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md) 1.16, [drift](../specs/drift.md) 1.17, [validation](../specs/validation.md) 1.42. Where this RFC and a spec differ, the spec wins.
- **Issue:** [opentidehq/opentide#4227](https://github.com/opentidehq/opentide/issues/4227) (epic); findings [#4207](https://github.com/opentidehq/opentide/issues/4207), [#4208](https://github.com/opentidehq/opentide/issues/4208), [#4209](https://github.com/opentidehq/opentide/issues/4209), [#4223](https://github.com/opentidehq/opentide/issues/4223)
- **Implementation:** opentidehq/opentide#4227 and the issues above

## Summary

A HarfangLab tenant gets one source id per rule kind. Drift compares each kind's own members and ignores the newlines ending `content`. Schema ids are unchanged; the source change is **breaking** for a tenant with no source id.

## Motivation

1. **One source id cannot serve both kinds** ([#4207](https://github.com/opentidehq/opentide/issues/4207)): Sigma and YARA sources have separate ids, and the issue reports that the wrong kind is answered 404.
2. **A Sigma `content` reads changed after every deploy** ([#4208](https://github.com/opentidehq/opentide/issues/4208)): the final newline.
3. **A YARA file's own values were differences** ([#4209](https://github.com/opentidehq/opentide/issues/4209)). The request bodies were fixed in [harfanglab-1.0](../specs/platforms/harfanglab-1.0.md#request-bodies) 1.13; the comparison follows them.

The stripped final newline was observed live on a HarfangLab 6.3.25 tenant (#4208, which names no kind). `block_on_agent`, `quarantine_on_agent`, and `enabled` on a YARA file are documentation-derived and unconfirmed: #4209's evidence is documentation and OpenTide code run on tenant data.

## Detailed design

- `specs/platforms/harfanglab-1.0.md`: `sigma_source_id` and `yara_source_id` in `[tenants.setup]`; `source_id` deprecated as the fallback; a kind with no source fails `compile_missing_field`, except a `DELETION`, which never does; retire ownership is checked against the source of the rule's kind; drift compared members per kind, `content` without final newlines (U+000A only, no CRLF normalisation), and only `rule_confidence_override` and `rule_level_override` may be left out of a body without counting.
- `specs/validation.md`: advisory `harfanglab_source_id_deprecated`.
- `specs/drift.md`: a rule that does not compile is `unreadable`, reason `rule not compiled (<code>)`; every selected pair MUST be compared or reported, never both, never neither.
- `fixtures/platforms/harfanglab/`: tenants with two keys, one missing, and the deprecated key. `fixtures/drift/harfanglab/`: the YARA bodies carry a source and the agent flags.
- No vocabulary or schema change.

### Upgrade

**Breaking.** A rule of a kind with no source id now fails `compile_missing_field`; before, it was sent with `source_id: null`. Set `sigma_source_id` and `yara_source_id` on every HarfangLab tenant and remove `source_id`. A configuration with `source_id` alone keeps deploying, with a warning. There is no tooling beyond the warning and the error.

## Drawbacks

A tenant with no source configured stops deploying. A tenant that sets only `source_id` while its sources differ still writes one kind to the wrong one; the warning is the signal.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| Two `manual = true` tenants, one per kind | Splits one tenant into two |
| Keep sending no source | The write is answered 404 where the source is of the wrong kind |
| Require an exact final newline | Every Sigma rule reads drifted after every deploy |

## Unresolved questions

1. **The final newline of a YARA `content`.** Observed stripped (#4208) with no kind named. Position: ignored on both kinds.
2. **`enabled` and the agent flags on a YARA file.** Position: documentation-derived; compare the flags, never `enabled`.

A YARA file's vendor-assigned id ([#4194](https://github.com/opentidehq/opentide/issues/4194)) is not settled by this text; it is proposed separately, stacked on this change.
