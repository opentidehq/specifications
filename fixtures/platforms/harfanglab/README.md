# HarfangLab fixtures

**Every file here is synthetic. None is a recorded tenant answer or request.**
`scripts/test_platform_harfanglab.py` checks them.

- `tenant.toml`, `rule-*.api.json`: a tenant, and the [request bodies](../../../specs/platforms/harfanglab-1.0.md#request-bodies) of `harfanglab-sigma-groups.yaml` and `harfanglab-yara-multi-os.yaml` on it. The tenant names a source per kind ([harfanglab-1.0](../../../specs/platforms/harfanglab-1.0.md#tenant-setup)).
- `tenant-no-yara-source.toml`: a YARA rule on it fails `compile_missing_field`, unless it is being deleted. A YARA deletion on it fails `harfanglab_rule_lookup_failed` and sends no `DELETE`.
- `tenant-deprecated-source-id.toml`: the one deprecated `source_id`, which warns `harfanglab_source_id_deprecated`.
- `complete-yara-signature.yaml`, `minimal.yaml`, `yara-signature.*.api.json`: a complete and a minimal block in the signature form, and the complete one's requests on `tenant.toml`, for a rule named `HarfangLab YARA complete` of severity `High`. The recorded id `yara-file-a1` is made up.
- `lookup.json`: list pages and the outcome of the marker lookup. The page members `count`, `next`, `results` are the assumed Django REST framework form, unverified.
- `leftover.json`: the answers to the read of `SigmaRule/{uuid}/` after the YARA rule `harfanglab-yara.yaml` deploys to `tenant.toml`, and the finding each gives ([harfanglab-1.0](../../../specs/platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant) 1.20).
- `leftover-yara.json`: the run's YARA listing, as `tenant.toml`'s tenant would answer it, when the Sigma rule `harfanglab-sigma.yaml` deploys, and the findings each gives: none with no complete listing ([harfanglab-1.0](../../../specs/platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant) 1.23).
- `rule-harfanglab-sigma-groups.check.api.json`, `live-check.json`: the body the [tenant check](../../../specs/platforms/harfanglab-1.0.md#tenant-check-of-a-sigma-rule) of `harfanglab-sigma-groups.yaml` sends to `tenant.toml`, and its verdicts, as the first rule checked there. `answers` are, in order, the read of the check id, the `POST`, and the read after it (`null`: no answer came), as many as the check asks for. The form of an accepted dry run is assumed, unverified.
