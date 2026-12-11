---
spec: configuration
version: "1.2"
schema_id: null
status: normative
supersedes: null
---

# Configuration and overrides

## Summary

opentide merges bundled package configuration with optional client overrides from `.opentide/configurations/`. Deep merge applies at the TOML key level; later layers override earlier ones for scalar and replaced subtrees.

## Requirements

- Bundled configuration MUST include `paths.toml` (or equivalent `global` alias).
- Client overrides MUST live only under `.opentide/configurations/` in the discovered workspace.
- Merge order MUST be: bundled package → bundled platforms → client workspace → parent instance (if applicable).
- Vocabulary files MUST NOT be overridden by clients; extensions use `schema.toml` only.
- Files under `.opentide/schemas/` MUST NOT be treated as configuration overrides.
- Platform configurations MUST be keyed by `platform.identifier`, `tide.identifier`, or filename stem.

## Definition

### Merge layers

| Layer | Source | Notes |
|-------|--------|-------|
| 1. Bundled | `opentide.data.configurations/` | `paths.toml`, `deployment.toml`, `schema.toml`, etc. |
| 2. Bundled platforms | `configurations/platforms/*.toml` | Merged into `platforms` / `systems` |
| 3. Client workspace | `.opentide/configurations/` | Deep-merged on top |
| 4. Parent instance | `../.opentide/configurations/` | When workspace is nested |

An additional implementation-only layer applies during opentide's own test suite (selected by `OPENTIDE_TIDE_WORKSPACE`); it is not part of a normal client workspace and authors can ignore it.

If bundled config lacks `global`, `paths` is aliased to `global`. If `platforms` is absent, `systems` is used as fallback.

### Overridable configuration files

| File | May override? | Purpose |
|------|---------------|---------|
| `paths.toml` | Yes | Workspace directory paths |
| `deployment.toml` | Yes | Rule lifecycle statuses and promotion |
| `schema.toml` | Yes | Template defaults, vocabulary extensions |
| `visibility.toml` | Yes | Assets, log sources (each named by its dataset, with optional columns) and external detectors ([visibility.md](visibility.md)) |
| `documentation.toml` | Yes | Documentation generation settings |
| `platforms/*.toml` | Yes | Per-platform connection and behavior, tenants, and [`[[modifiers]]`](modifiers.md) |
| `sharing.toml` | Yes | Every sharing integration block (`[[misp]]`), in one file |
| `sharing/*` | **No** | Not a configuration location. Sharing blocks live in `sharing.toml`. |
| Vocabulary `.vocab.toml` | **No** | Canonical in `specifications/vocabularies/` |
| `.opentide/schemas/*` | **No** | Generated artifacts |

### Configuration discovery

- Top-level `.toml` files in a configuration directory map to keys by filename (without `.toml`).
- Subdirectories (e.g. `platforms/`) map to nested dicts; each file becomes an entry keyed by platform identifier.
- Sharing is the exception: one `sharing.toml` holds every destination as a top-level integration array (`[[misp]]`). Implementations MUST NOT treat `.opentide/configurations/sharing/` as a configuration directory.

### Generated drift job

The `drift` job of the generated pipeline ([drift](drift.md#continuous-integration)) is set by `opentide setup ci` flags, not by a configuration file. A regenerate keeps them: the generated file's `regenerate with` line records them.

| Option | `setup ci` flag | Manual run input | Default | Effect |
|--------|-----------------|------------------|---------|--------|
| On | `--drift` | none | off | Emits the job. |
| Tenants | `--drift-strategy` | `strategy` | `RELEASE` | `RELEASE`: production only. `PREVIEW`: staging, with inflight. `all`: both. |
| Platforms | `--drift-platform`, repeatable | `platform` | every enabled platform | Limits the reads and the credentials mapped. |
| Tenant | none | `tenant` | every tenant in scope | One tenant. |
| Schedule | `--drift-schedule` | none | `17 3 * * *` UTC | The cron written to the file. GitLab keeps it in the pipeline schedule. |
| Issue | `--drift-issue` / `--no-drift-issue` | none | on | Off: the run only fails and keeps its reports. |

### Path resolution

Path values in merged configuration MUST resolve to absolute paths, including legacy aliases (the `tide` and `core` path groups map onto their modern equivalents).

## Relationships

- [workspace.md](workspace.md) — default paths from `paths.toml`
- [deployment.md](deployment.md) — `deployment.toml` semantics
- [specs/vocabularies/format.md](vocabularies/format.md) — vocabulary extension via `schema.toml`
- [platforms/index.md](platforms/index.md) — platform TOML under `platforms/`
- [modifiers.md](modifiers.md) — `[[modifiers]]` in a platform file
- [sharing.md](sharing.md) — single-file `sharing.toml`, integration arrays merged by `name`
- [visibility.md](visibility.md) — `visibility.toml`, `visibility::1.0`

## Defaults & overrides

Package defaults ship in the PyPI wheel (`get_data_root()`). Clients deep-merge overrides from `.opentide/configurations/`. Scalar values replace; nested tables merge recursively; arrays replace. The one exception is `sharing.toml`, whose top-level arrays of tables merge entry by entry on `name` ([sharing.md](sharing.md)).

## Examples

Platform override pattern: `.opentide/configurations/platforms/sentinel.toml` with `[platform] enabled = true`.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.2 | 2026-12-11 | The options of the generated `drift` job, set by `opentide setup ci` flags; no new configuration file ([drift](drift.md), [RFC 0024](../rfcs/0024-drift-detection.md)). |
| 1.1 | 2026-12-10 | A platform file's `[[modifiers]]` follow [modifiers](modifiers.md) ([RFC 0026](../rfcs/0026-typed-tenant-modifiers.md)). |
| 1.0 | 2026-09-28 | `sharing.toml` is overridable; its integration arrays (`[[misp]]`) merge by `name`. `sharing/` is not a configuration location. |
| 1.0 | 2026-06-25 | Initial spec from opentide `core/files.py` |
