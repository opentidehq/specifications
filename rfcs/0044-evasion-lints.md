# RFC 0044: Evasion lints

- **RFC:** 0044
- **Title:** Evasion lints: find the bypasses a detection query leaves open, in every query language
- **Author:** opentide maintainers
- **Status:** superseded
- **Created:** 2026-12-23
- **Superseded:** 2026-12-24, by [RFC 0048](0048-linting.md#9-evasion-lints-the-17-classes-at-a-glance), a draft that now holds all of it. These are lints that plug into RFC 0048's design, [not a change to the framework of their own](../GOVERNANCE.md#when-a-change-needs-an-rfc). This RFC was never accepted.
- **Full text:** [as proposed](https://github.com/opentidehq/specifications/blob/ce4f01c31f2d9c7c16ae7ebb31178029add4e67f/rfcs/0044-evasion-lints.md)

## Summary

opentide reports the ways around a detection rule, for the 17 classes of the Adversarial Detection Engineering framework. Each lint is written once, over the detection MIR. The number stays taken, and this page stays so that links to it work.

## Where each part is now

| Part of RFC 0044 | In RFC 0048 |
|---|---|
| Summary | [Section 9](0048-linting.md#9-evasion-lints-the-17-classes-at-a-glance) |
| Motivation | [Motivation](0048-linting.md#why-lint-for-evasion) |
| 1. Affected specs | [Section 1](0048-linting.md#1-affected-specs), and [section 4](0048-linting.md#4-the-lints) for the level of `query_never_matches` |
| 2. How a lint reads the MIR | [Section 10](0048-linting.md#10-how-an-evasion-lint-reads-the-mir) |
| 3. The lists | [Section 11](0048-linting.md#11-the-lists) |
| 4. The 17 classes | [Section 12](0048-linting.md#12-the-17-classes) |
| 5. Lints and proofs | [Section 13](0048-linting.md#13-evasion-lints-and-proofs) |
| 6. What Verus proves about the lints | [Section 14](0048-linting.md#14-what-verus-proves-about-the-evasion-lints) |
| 7. Levels | [Section 15](0048-linting.md#15-levels-of-the-evasion-lints) |
| 8. Allowing a finding | [Section 16](0048-linting.md#16-allowing-an-evasion-finding) |
| 9. Fixtures | [Section 17](0048-linting.md#17-fixtures-of-the-evasion-lints) |
| 10. Implementation order | [Section 18](0048-linting.md#18-implementation-order-of-the-evasion-lints) |
| 11. Security and confidentiality | [Section 19](0048-linting.md#19-security-and-confidentiality) |
| Drawbacks, Alternatives, References | The sections of the same name |
| Evidence | [Evidence for the evasion lints](0048-linting.md#evidence-for-the-evasion-lints) |
| Appendix A: The lists in full | [Appendix B](0048-linting.md#appendix-b-the-lists-in-full) |
