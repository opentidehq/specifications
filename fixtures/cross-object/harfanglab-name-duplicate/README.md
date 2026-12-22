# `harfanglab_rule_name_duplicate`

A workspace of four HarfangLab rules ([harfanglab-1.0](../../../specs/platforms/harfanglab-1.0.md#advisories) 1.20).
`expected.json` is the one finding validation reports: on the later of the two Sigma rules named
`Command shell started`. The YARA rule of that name is another kind, and `command shell started` is
another name, so neither counts. Index order is path order within the `rule` family.
`scripts/test_platform_harfanglab.py` checks it.
