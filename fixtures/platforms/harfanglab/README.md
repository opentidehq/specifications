# HarfangLab fixtures

**Every file here is synthetic. None is a recorded tenant answer or request.**
`scripts/test_platform_harfanglab.py` checks them.

- `tenant.toml`, `rule-*.api.json`: the tenant and request bodies of [RFC 0043](../../../rfcs/0043-harfanglab-rule-block-corrections.md). The tenant names a source per kind ([harfanglab-1.0](../../../specs/platforms/harfanglab-1.0.md#tenant-setup)).
- `tenant-no-yara-source.toml`: a YARA rule on it fails `compile_missing_field`, unless it is being deleted.
- `tenant-deprecated-source-id.toml`: the one deprecated `source_id`, which warns `harfanglab_source_id_deprecated`.
- `leftover.json`: the answers to the read of `SigmaRule/{uuid}/` after the YARA rule `harfanglab-yara.yaml` deploys to `tenant.toml`, and the finding each gives ([harfanglab-1.0](../../../specs/platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant) 1.20).
