# HarfangLab fixtures

**Every file here is synthetic. None is a recorded tenant answer or request.** They state what
[harfanglab-1.0](../../../specs/platforms/harfanglab-1.0.md#tenant-setup) asks of a tenant's source keys;
`scripts/test_platform_harfanglab.py` checks them.

- `tenant.toml`: a tenant with both source keys.
- `tenant-no-yara-source.toml`: a YARA rule on it fails `compile_missing_field`.
- `tenant-deprecated-source-id.toml`: the one deprecated `source_id`, which warns `harfanglab_source_id_deprecated`.

Each file's first line names its code, where it has one.

## Source keys (RFC 0042)

- `tenant.toml` (above) names a source per kind.
- `tenant-no-yara-source.toml`: a YARA rule on it fails `compile_missing_field`.
- `tenant-deprecated-source-id.toml`: the one deprecated `source_id`, which warns `harfanglab_source_id_deprecated`.

The last two are synthetic; `scripts/test_platform_harfanglab.py` checks them.
