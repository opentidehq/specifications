# RFC 0053: Configuration and repository versions

- **RFC:** 0053
- **Title:** Configuration and repository versions: every configuration file names its schema, and `opentide.lock` names the opentide a repository uses
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-25
- **Extends:** question 1, adds `specs/lock.md`
- **Spec:** on acceptance: `specs/lock.md` (new), and the files of [section 8](#8-affected-files-on-acceptance)
- **Issue:** [specifications#438](https://github.com/opentidehq/specifications/issues/438)
- **Breaking:** yes, in opentide 2.0.0. A repository without the two markers is refused, and `opentide lock` and `opentide migrate configuration` add them ([section 5](#5-when-it-is-enforced))
- **Related:** the drafts [RFC 0039](0039-environments-and-reconciled-releases.md) (environments), [RFC 0051](0051-visibility-2.0.md) (visibility 2.0) and [RFC 0052](0052-threat-simulation.md) (threat simulation), which each change or add a configuration file

## Summary

A rule says which schema it follows. A configuration file does not, and nothing in a repository says which
opentide it is meant for. This RFC adds both markers:

1. Every file in `.opentide/configurations/` starts with `schema`, such as `schema = "visibility::1.0"`.
2. `opentide.lock`, at the root of the workspace, holds one exact opentide version. The pipeline installs it, the editor follows
   it, and an older opentide refuses to work on the repository.

opentide 1.7.0 reads and writes both, and warns. opentide 2.0.0 enforces them.

## Motivation

### An older opentide skips what it does not know

`exclusions.toml` arrives in opentide 1.6.0. We gave a repository with a valid `exclusions.toml` to the
released 1.4.1 and 1.5.2. `opentide validate --check configuration` passed, and `opentide deploy --dry-run`
exited 0 and compiled the rule without its exclusion. Neither said a word about the file. A file named
`simulation.toml` got the same silence.

So one laptop or one pipeline that is a release behind can put back every alert that a team excluded, and
report success. Each configuration file added later has the same problem.

### Nothing says which opentide a repository is for

The version is written in up to three places, and they do not know about each other:

| Place | Who follows it |
|-------|----------------|
| `OPENTIDE_VERSION` in the generated pipeline | CI |
| `uv.lock`, `requirements*.txt` or `pyproject.toml`, if the team has one | The team's installs, and the VS Code extension's "use pinned version" |
| Nothing | Everybody else: the CLI on a laptop, an agent's MCP server, the extension's own copy |

The pipeline's pin is also the version of whoever last ran `opentide setup ci`. We generated a pipeline with
1.5.2 and ran `setup ci` again with 1.4.1. The pin went back to 1.4.1, and no warning mentioned the version.

### A changed file cannot say that it changed

Three drafts redesign configuration: RFC 0039 replaces the statuses in `deployment.toml`, RFC 0051 replaces
`visibility.toml`, and RFC 0052 adds `simulation.toml`. Without a marker, opentide has to guess the shape from
the keys that are there, which [versioning](../specs/versioning.md) forbids for objects.

The specs already name contracts for several files (`drift.policy::1.0`, `backtest.policy::1.0`,
`lint.policy::1.0`, `exclusions.policy::1.0`, `visibility::1.0`). Only `exclusions.toml` can state its own.

## Detailed design

### 1. The `schema` key

```toml
# .opentide/configurations/visibility.toml
schema = "visibility::1.0"

[[logsources]]
name = "Contoso_Audit_CL"
```

- Every `.toml` file that opentide reads under `.opentide/configurations/` MUST have a top-level string
  `schema`, the identifier of its shape.
- The identifiers of version 1.0 are:

| File | `schema` | |
|------|----------|---|
| `backtest.toml` | `backtest.policy::1.0` | exists |
| `drift.toml` | `drift.policy::1.0` | exists |
| `exclusions.toml` | `exclusions.policy::1.0` | exists |
| `lint.toml` | `lint.policy::1.0` | exists |
| `visibility.toml` | `visibility::1.0` | exists |
| `deployment.toml` | `deployment.config::1.0` | new |
| `documentation.toml` | `documentation.config::1.0` | new |
| `organisation.toml` | `organisation.config::1.0` | new |
| `paths.toml` | `paths.config::1.0` | new |
| `sharing.toml` | `sharing.config::1.0` | new |
| `platforms/<id>.toml` | `platform.config::<id>::1.0` | new |

- A platform file's identifier is not `platform::<id>::1.0`. That one names the block in a rule, and the two
  change apart.
- A file added later brings an identifier from its first release. RFC 0052's is `simulation.config::1.0`.
- An identifier that this opentide does not know, or that belongs to another file, MUST be the error
  `configuration_schema_unknown`. The command MUST stop before it contacts a tenant. The message names the
  file, the identifier found, the ones this opentide reads, and the version in the lock.
- opentide MUST NOT infer the revision from the keys, and MUST NOT read an unknown one as the newest.

**When the number changes.** A file gets a new major revision when it is redesigned, so that both shapes have
to be read for a while. That takes an RFC, as [governance](../GOVERNANCE.md#when-a-change-needs-an-rfc) says.
A new optional key opens no revision: an older opentide reports it as an unknown key, and the lock has already
stopped it. The minor number stays 0 unless a later RFC finds a use for it.

**Layers.** Each layer's file states its own `schema`, the bundled one included, and is read under it.
`schema` is not a setting, so it does not merge. Files of one name in two layers MUST have the same major
revision, else `configuration_schema_layers`, which names both paths. opentide ships a bundled default for
each major revision it reads.

### 2. Files opentide does not read

Today the editor can report `not_a_configuration_file` and the command line does not. Every command that
reads the configuration MUST report a `.toml` file under `.opentide/configurations/` that it does not know.
This also catches `exclusion.toml`, where a missing letter turns off every exclusion in it.

It is a warning in 1.7.0 and an error in 2.0.0. A platform file of an installed plugin is known. Files that do
not end in `.toml` are ignored.

### 3. The lock

```toml
# opentide.lock
# Written by `opentide lock`. Commit it.
version = "2.0.1"
```

- `version` is one exact released version, `X.Y.Z` or `X.Y.ZrcN`. A range MUST be refused: two releases can
  give two verdicts on one rule, so "2.0 or later" does not say what was tested.
- The lock holds nothing else ([why](#what-else-it-could-hold)), and an unknown key is an error.
- **It has no `schema`, because `version` already says which format the lock has.** That works only if every opentide
  can find `version` in every lock, so this part never changes, in any later release: the file is TOML, and its first
  key is `version`, on a line of its own as above, before any table.
- `version` MUST be read and compared first, and the rest of the lock after it. An older opentide that meets a key
  added later then says that it is too old, and not that the lock is invalid. A newer one knows the format of each
  earlier version.
- A malformed lock is `opentide_lock_invalid`, an error for every command that needs it.
- Every workspace has its own. A nested workspace does not read the lock of its parent folder.

**Where it is.** In the root of the workspace, the folder that holds `.opentide/`. In a repository with two
workspaces each has its own, such as `teams/soc/opentide.lock`. The lock does not make a folder a workspace:
`.opentide/` and `objects/` do that, as today.

#### The root, or `.opentide/`

| | Root of the workspace | `.opentide/` |
|---|---|---|
| Who has to find it | People, agents, CI and update bots need it before opentide is installed. It is in the first listing of the folder | Hidden by `ls` and by many file pickers, in a folder that is mostly generated |
| What others do | `uv.lock`, `Cargo.lock`, `flake.lock`, `.terraform.lock.hcl`, `rust-toolchain.toml`, `.nvmrc` | Gradle's and Maven's wrappers keep their version in a subfolder |
| Tidiness | One more file in the root | None. Everything opentide owns stays in one folder |
| Copying or moving a workspace | Can be left behind, and then `opentide_lock_missing` says so | Moves with the folder |
| Several workspaces in one repository | One in each workspace | The same |
| Renovate | Works with a custom manager | The same |
| Dependabot | No custom files | The same |
| Diffs on GitHub | Shown. Only known lock files are collapsed | The same |

The root wins on the first row, and that row is what the file is for: it answers "which opentide do I install?"
for someone who has none yet. `.opentide/` wins on tidiness, which is worth less than being found. The other rows
are equal or end in a clear error.

Renovate was run on all three places, `.opentide/opentide.lock`, `opentide.lock` and `teams/soc/opentide.lock`, with
one custom manager and the version 1.5.0. It proposed 1.5.2 in each.

#### What else it could hold

A fact belongs in the lock when opentide or its installer needs it before it reads the rest, and when it is not
written elsewhere. Only the version passes:

| Candidate | Why not |
|-----------|---------|
| Its own `schema` | `version` says it. A second number could only repeat it or disagree with it |
| Platform plugins and their versions | The nearest to a yes. A plugin that is not installed fails `validate`, but `deploy` skips its rules with a warning and exits 0. The generated pipeline installs no plugin, though, and private packages need an index and credentials. That is a design of its own. `[plugins]` can be added then, in the release that brings it |
| Hashes of the release | One per system and Python version. pip checks hashes only when every package has one, and PyPI does not let a file be replaced. A team that wants them has `uv.lock` |
| The specifications' tag, or the schemas in use | Each release has its specifications, and each file names its schema. A copy could disagree |
| The version of the agent skills | The skills are copied into the repository, so Git has the exact text |
| Options of the generated pipeline | They are in the header of the generated file |
| When it was changed, and by whom | Git says so, and a date makes merge conflicts |
| Which opentide last deployed to a tenant | It changes with a run and not with a decision. It would belong in deployment state |

**`opentide lock`** writes the version that is running.

- It MUST NOT lower the version. To go back, revert the commit.
- It lists the files that a migration would change, and changes none of them.
- `opentide setup` and `opentide setup ci` write the lock when there is none. Nothing else than `opentide lock`
  changes one that exists.

### 4. What each opentide does

The running version is compared with the lock, patch and release candidate included.

| Running | Reading: `validate`, `lint`, `query`, `deploy --dry-run` | Writing: `deploy`, `generate`, `new`, `sync`, `migrate`, `setup`, `share`, `drift fix` |
|---------|------|------|
| The locked version | Works | Works |
| Newer | Works, with a one-line note on stderr | `opentide_version_newer`, exit 2: run `opentide lock` first |
| Older | `opentide_version_older`, exit 2 | `opentide_version_older`, exit 2 |

- **Older is refused for reading too**, because its "passed" can be wrong: it does not know what it skipped.
- **Newer may read**, because [versioning](../specs/versioning.md) makes it read every earlier shape. It may not
  write, because it could write a schema or a state that the locked version cannot read.
- Each message ends with the command that fixes it, such as `uvx opentide@2.0.1 validate`.
- `lock`, `doctor`, `info`, `explain`, `--help` and `--version` always work.
- In a repository without a lock, `setup` and `migrate configuration` work too, so that the markers can be added.
- With `--json` the note is a diagnostic, so that stdout stays one document.

**CI.** The generated pipeline reads the lock in place of `OPENTIDE_VERSION`:

```bash
version="$(sed -n '/^version = /{s/^version = "\([0-9]*\.[0-9]*\.[0-9]*\(rc[0-9]*\)\{0,1\}\)"$/\1/p;q;}' "$OPENTIDE_REPO_ROOT/opentide.lock")"
pip install "opentide==${version:?opentide.lock has no valid version}"
```

- An upgrade is then a change of one line, and the pull request that makes it is tested with the new version.
- The pattern accepts a version and nothing else. We gave it `2.0.1; curl x | sh` and
  `2.0.1 --index-url http://x`: both gave an empty string, which stops the job. A pull request can choose
  another released opentide, which on GitHub it can do today by editing the workflow.
- It reads the first `version` line and stops there, so a table added later with a `version` of its own changes
  nothing.
- The lock MUST be written with LF line endings, also on Windows: the same pattern gives an empty string for a
  line that ends in CRLF.
- `setup ci` no longer writes a version, so it can no longer put an old one back. On GitLab, a group variable
  called `OPENTIDE_VERSION` no longer overrides the repository.

**Editors.** The language server MUST NOT stop. It reports one diagnostic on the lock when versions differ.
The VS Code extension reads the lock before `uv.lock`, `requirements*.txt` and `pyproject.toml`, and runs the
locked version the way it runs a pinned one today, not in Restricted Mode.

**Other pins.** The lock is the version the repository is for. When `uv.lock`, `requirements*.txt` or
`pyproject.toml` pins another one, `opentide doctor` warns and names both.

### 5. When it is enforced

| | 1.6 and earlier | 1.7.0 and later 1.x | 2.0.0 |
|---|---|---|---|
| A file without `schema` | Normal | Read as `1.0`, with a note in `doctor` | Error `configuration_schema_missing` |
| A file with `schema` | `validate` refuses most files, see below | Read under it | Read under it |
| An unknown `schema` | As above | Error | Error |
| An unknown file | Silent | Warning | Error |
| No lock | Normal | Works, with a note in `doctor` | Error `opentide_lock_missing` |
| Older than the lock | Cannot know | Warning. An error when the lock's major version is higher | Error |
| Newer than the lock | Cannot know | Note | Note to read, error to write |

- **1.7.0 brings no break.** `opentide setup` writes both markers in new repositories, and
  `opentide migrate configuration --apply` adds them to an existing one.
- **1.x stops at a 2.0 repository** from the first release that reads the lock. No repository is locked to 2.0
  before 2.0.0 exists, so this breaks nobody, and it is the case that matters most.
- **2.0.0 is the right place for the break.** RFC 0039 and RFC 0051 are booked for it and need the markers, and
  a repository is migrated once for all of them.

**Releases that are out cannot learn the lock, but most stop at the new key.** We added `schema` to each file and
ran `validate --check configuration` with 1.4.1 and 1.5.2. Both refused it in `visibility.toml`,
`deployment.toml`, `backtest.toml`, `drift.toml`, `documentation.toml`, `paths.toml` and
`platforms/sentinel.toml`. They accepted it in silence in `lint.toml`, `sharing.toml` and `organisation.toml`.
In the generated GitHub pipeline no deploy job runs after a failed `validate`, so an old pipeline stops as soon as one
platform file has the key. `opentide deploy` on its own did not stop at the key in a platform file.

This also means that the pipeline has to run 1.7.0 before the keys are added. `opentide migrate configuration`
therefore refuses while a generated pipeline still pins an earlier version, and says how to regenerate it.

### 6. Upgrading a repository to 2.0.0

```bash
uv tool upgrade opentide
opentide lock                           # writes opentide.lock
opentide setup ci github --yes          # the pipeline reads the lock from now on
opentide migrate configuration          # shows what would change
opentide migrate configuration --apply  # adds `schema` to each file
```

All of it fits in one pull request.

`schema` goes above every table, after a leading comment. Comments, key order and line endings stay. The command
reads its result back and compares the merged configuration with the one before. When they differ it writes
nothing.

`migrate configuration` adds the key and changes no shape. Moving `visibility.toml` to 2.0 is RFC 0051's migration, and the
statuses are RFC 0039's.

### 7. Codes

| Code | 1.7.0 | 2.0.0 | Trigger |
|------|-------|-------|---------|
| `configuration_schema_missing` | info, in `doctor` | error | A configuration file has no `schema` |
| `configuration_schema_unknown` | error | error | The identifier is unknown, or belongs to another file |
| `configuration_schema_layers` | error | error | Two layers of one file have different major revisions |
| `not_a_configuration_file` | warning | error | A `.toml` file opentide does not read |
| `opentide_lock_missing` | info, in `doctor` | error | The workspace has no lock |
| `opentide_lock_invalid` | error | error | The lock is not TOML, has another key, or its version is not exact |
| `opentide_version_older` | warning; error across major versions | error | The running opentide is older than the lock |
| `opentide_version_newer` | info | info to read, error to write | The running opentide is newer than the lock |

### 8. Affected files on acceptance

- `specs/lock.md` (new): sections 3 and 4.
- `specs/configuration.md`: section 1 with the table of identifiers, section 2, and `organisation.toml`, which
  its table of files leaves out today.
- `specs/versioning.md`: configuration files join objects and platform blocks. A missing marker is an error for
  them too.
- `specs/workspace.md`: the lock in the layout of a workspace, and the install step of the CI jobs.
- `specs/validation.md`: the codes.
- `specs/exclusions.md`: `schema` is no longer optional in `exclusions.toml`.
- `specs/visibility.md`, `specs/drift.md`, `specs/backtest.md`, `specs/linting.md`, `specs/sharing.md`: the key in
  the file's definition and examples.
- `fixtures/`: a valid file of each kind, one with an unknown identifier, two layers that disagree, and locks that
  are valid, malformed, and a range.
- RFC 0051, while it is a draft: each file of its folder starts with `schema = "visibility::2.0"`. It allows
  only one key at the top of a file today.
- No object schema and no vocabulary changes.

## Drawbacks

- Everyone has to run a few commands before 2.0.0, and every configuration file gets one more line.
- A person whose opentide is behind has to upgrade before they can validate, also when the difference would not
  have mattered. The message gives a command that needs no install.
- A pipeline that installs the newest opentide without a pin stops on the day of a release, until someone runs
  `opentide lock`. It would have changed version unseen before.
- The version may now be in both the lock and `uv.lock`. `doctor` compares them, and cannot keep them equal.

## Alternatives

- **The lock in `.opentide/`.** Tidier, and harder to find ([the comparison](#the-root-or-opentide)).
- **One version for all configuration**, such as `configuration::1.0`. One number is simpler. But one redesigned
  file would then raise the version of all the others, and five files have a contract of their own
  already.
- **The version as a key in a configuration file.** A parent folder's layer could then change it, and a machine
  would edit a file people write.
- **A minimum version** in place of an exact one, as `required_version` in Terraform or
  [`require-dbt-version`](https://docs.getdbt.com/reference/project-configs/require-dbt-version) in dbt. It says
  what may run, and not what was tested. CI needs an exact version anyway, so there would be two.
- **Only the lock, without `schema`.** The lock says what the reader must be, and not which of two shapes a file
  has. Both shapes of `visibility.toml` have to be read by one release.
- **Only `schema`, without the lock.** A file that an older opentide has never heard of is not opened, so its
  `schema` is not read either. That is the failure we measured.
- **Rely on `uv.lock`.** Teams that install with pip, npm or a binary have none.

## Unresolved questions

1. **The first release that reads the markers.** Position: 1.7.0, since the scope of 1.6.0 is settled. Every
   release that ships without it is one that can never notice a newer repository.
2. **A newer opentide that writes.** Position: refuse in 2.0.0. A warning would be easier on teams without a pin,
   and would let one laptop write a state that the pipeline cannot read.
3. **The name.** `opentide.lock` is not a lock on a tenant, a word that
   [deployment-state](../specs/deployment-state.md) uses for CI jobs. Position: keep it, since developers know lock
   files.

## References

- Issue: [specifications#438](https://github.com/opentidehq/specifications/issues/438)
- Measured on 2026-12-25 with the released opentide 1.4.1 and 1.5.2 from PyPI, on a repository made by
  `opentide setup` with one Sentinel rule. `deploy` ran with `--dry-run`, so no tenant was contacted.
- opentide: [the generated pipeline's version](https://github.com/opentidehq/opentide/blob/development/docs/usage/workflows/ci-cd-options.md#upgrade-opentide-in-the-pipeline)
- uv: [`required-version`](https://docs.astral.sh/uv/reference/settings/#required-version), which stops with an error when the running version does not meet it
- Terraform: [`required_version` and the state's version](https://developer.hashicorp.com/terraform/tutorials/configuration-language/versions)
