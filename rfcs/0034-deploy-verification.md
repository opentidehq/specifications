# RFC 0034: Deploy verification

- **RFC:** 0034
- **Title:** Deploy verification: read each rule back after a deploy writes it
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-13
- **Accepted:** 2026-12-18. The normative text is [deployment](../specs/deployment.md#deploy-verification) 1.14. The unresolved questions are resolved below. Implemented in opentide ([opentide#4075](https://github.com/opentidehq/opentide/pull/4075), [opentide#4039](https://github.com/opentidehq/opentide/issues/4039)) and run against real Elastic 8.19 and 9.5, Splunk 9.4 and 10.6, and Graylog 6.3 and 7.2, where every rule a deploy wrote read back verified.
- **Issue:** [opentidehq/specifications#172](https://github.com/opentidehq/specifications/issues/172)
- **Precedent:** Splunk search macros already read each macro back after a write and report `splunk_macro_unverified` ([splunk-macros-1.0](../specs/platforms/splunk-macros-1.0.md), [RFC 0033](0033-splunk-search-macros.md)); this RFC generalises that to rules.
- **Related:** [drift](../specs/drift.md) 1.15 ([RFC 0024](0024-drift-detection.md)), whose read-backs and unchanged checks this reuses; [deployment](../specs/deployment.md)

## Summary

After `opentide deploy` writes a rule, it MAY read the rule back by its remote id and check, with the platform's [unchanged check](../specs/drift.md#the-unchanged-check), that the tenant holds what was sent. A rule the tenant does not hold as sent is a deploy warning, `deploy_unverified`, with its differences. Verification is about soundness: it finds a deploy defect, or a vendor that accepted a write and kept something else, at the moment of the write.

## Motivation

A deploy reads a `2xx` as success. That does not prove the tenant holds what was sent. Every defect of RFC 0024 §11.2 was a write the vendor accepted while the rule on the tenant stayed different:

- CrowdStrike's `PATCH` drops nulls, so removed tactics and techniques stayed;
- Sentinel and Elastic copied back, or kept, fields opentide no longer sent;
- a HarfangLab YARA file was posted with no id, so it could never be updated or deleted;
- Splunk's check ignored `disabled`.

All were found by reading code, not by a deploy. Each would have been a `deploy_unverified` on the first deploy that hit it.

### Not drift

[Drift](../specs/drift.md) is hygiene. On a schedule, it asks whether each tenant still holds what the repository defines, whatever the cause: a console edit, a lost rule, a deploy that never ran. It reports the differences and corrects them in a chosen direction. It does not depend on a deploy, and it cannot tell a defect from a person's edit.

Verification is a correctness check of the deploy itself. It runs inside a deploy, on the rules that deploy wrote, a moment after writing them. A difference there is a fault of the write, not of anyone's later edit. The two features share parts (each platform's read-back and unchanged check, and the profiles that explain a difference), not purpose, command, report or exit codes.

## Detailed design

### Affected specs

- [deployment](../specs/deployment.md): the verification step, its row and its exit code.
- [configuration](../specs/configuration.md): the pipeline option.
- [drift](../specs/drift.md): none. Verification calls drift's read-backs and unchanged checks; drift does not change.
- The platform specs: none beyond naming which platforms support verification (those with a read-back).

### The step

After each rule a deploy creates, updates or disables:

1. read the rule by its remote id with the platform's read-back;
2. call `unchanged(held, sent)` with the body the deploy sent, its placeholders resolved as sent;
3. accepted: the row reads `verified`; rejected: the row reads `unverified`, with the differences the profile explains (`no_field_identified` when it finds none).

A deleted rule is verified absent (the read answers missing). A rule the deploy did not write (`unchanged`, skipped, failed) is not read.

### Requirements (proposed)

- Verification MUST NOT write. It reads only the rules the run wrote, once each, after the write.
- A rejected rule MUST NOT be rewritten by the same run.
- An `unverified` rule MUST be reported as `deploy_unverified` at severity warning, and MUST NOT by itself change the deploy's exit code. A difference after a write may be the vendor keeping something else, but it may as well be opentide reading the vendor's answer wrongly (a read-back or an unchanged check that does not yet know a form the vendor returns), so it is not proof that the deploy failed. `--strict` promotes it to an error, as it does other warnings.
- A read that fails MUST be reported per rule as `verify_unreadable`, at severity warning, and MUST NOT count as verified.
- A platform with no read-back MUST report `verify_unsupported` for its rules under `--verify`, never `verified`.
- Reports MUST apply drift's redaction: no `secrets` paths, values cut at 240 characters, differences only.

### Eventual consistency

Some tenants serve a read from a replica or an index refreshed after the write (Kibana, Splunk search heads). A rejected first read is retried with backoff, for a bounded window per platform (default 30 s), before the rule is `unverified`. The window is per platform, in its spec.

### Cost

One read per written rule. A platform with a request budget (Exabeam, 100 requests a minute) paces the reads under the same pacer as its writes. A list read (Bitdefender's paged `getCustomRulesList`) is made once per tenant after the writes, not per rule.

### Output

`--json` rows gain `verified: true | false | null` and, when false, `differences`. The text line reads `✓ updated · verified` or `⚠ updated · unverified`.

### Fixtures

The drift parity fixtures serve both features. Each platform that supports verification adds one case per §11.2-class defect: a held body after a write the vendor accepted but did not apply.

## Drawbacks

- One extra request per written rule, and latency from the consistency window.
- A false `unverified` from an unchanged check that is too strict, or from a read-back that misreads the vendor's answer. That is why it is a warning. The check is built to fail safe for drift (uncertain is changed), which under verification shows as noise. The parity fixtures bound it.

## Alternatives

- **Rely on the nightly drift run.** Late, and it cannot tell a deploy defect from a person's edit made since.
- **Read before every write.** It skips identical writes; it does not prove the write landed.
- **Trust the vendor's response body.** Few vendors echo the stored rule, and those that do echo the request, not the rule as stored.

## Unresolved questions

All resolved (maintainers, 2026-12-18):

1. **On by default**, `--no-verify` to opt out; never on a dry run. Verification exists to make a deploy's success sound, and an opt-in check is skipped exactly where it matters: every §11.2 defect lived in default runs. It costs one read per written rule, and its findings are warnings, so it cannot fail a pipeline that does not ask for `--strict`. A default "in CI for production tenants" would add a second notion of production beside the strategies and leave `PREVIEW` writes unproven.
2. `deploy_unverified` is a warning at exit 0; `--strict` makes it an error. The same holds for `verify_unreadable`. See Requirements.
3. **Never** write a rejected rule again in the same run. Verification must not write; a vendor that accepted a write and kept something else answers an identical second write the same way, so a retry doubles the writes and hides the defect; a false rejection would cause writes for nothing; and on a platform that creates without a caller's id a second create can duplicate the rule. Eventual consistency is met by reading again, not writing again.
4. **30 s on every platform**, paid once per run: only rejected reads are read again, all together, 1, 2, 4, 8 and 15 s after the first reads. No vendor documents a read-after-write guarantee that holds across its deployments, and the window costs time only when a read is already rejected. The windows are a table in [deployment](../specs/deployment.md#deploy-verification), not the platform specs; a platform may change its value there with evidence.

## References

- [opentidehq/specifications#172](https://github.com/opentidehq/specifications/issues/172)
- [RFC 0024](0024-drift-detection.md) §11.2, the deploy defects that motivated this
- [drift](../specs/drift.md) 1.15, the unchanged check and the read-backs
