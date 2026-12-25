---
spec: linting
version: "1.8"
schema_id: lint.policy::1.0
status: normative
supersedes: null
---

# Linting

## Summary

A lint is a finding about an object that is valid and still worth a second look: a rule that can never alert, a subquery that runs twice, a removed ATT&CK technique. This spec says what every lint has in common: a group, a default level, the file a team changes levels with (`.opentide/configurations/lint.toml`), the comment that accepts one finding, and the documentation page each lint must have.

The lints are data. [lints/catalogue.toml](../lints/catalogue.toml) lists 90 lints with their group and level, and [lints/pages/](../lints/pages) holds 27 pages: the lints that [RFC 0048](../rfcs/0048-linting.md) adds, and those of [evasion](evasion.md). What a lint finds is defined by its page, and by the RFC or spec its catalogue entry names. Every other RFC that adds lints adds their entries and pages when it is accepted.

opentide does not implement it yet: it is booked for 1.7.0 ([opentidehq/opentide#4889](https://github.com/opentidehq/opentide/issues/4889)).

## Requirements

Lints:

- Every code that `opentide lint` can report MUST be in the catalogue, with exactly one group and one default level.
- A lint MUST NOT change the rule model, and MUST NOT write to an object, except under `--fix`.
- A lint that lacks what it needs (a query that does not lower to the [MIR](mir.md), a `visibility.toml`, a tenant) MUST NOT report a finding or a pass. It MUST be listed as [skipped](#findings).
- A finding whose only source is a synced snapshot of the platform MUST start at `advisory` or `info`, whatever the lint's own level.
- Two lints MUST NOT report one mistake twice: the one whose entry names the other in `yields_to` is silent there.
- A new code MAY start at `warning` only when at least 20 findings on public rules were read, or all of them where there are fewer, and at least 80% were real, or when the finding is a lookup or arithmetic. `error` is only for a rule that cannot work. Every other new code starts at `advisory` or `info`, and only when at least half of the findings that were read were worth acting on or asking about. A code that finds nothing on public rules MAY start at `info` when a published mistake shows the need.
- A lint MUST have its [page](#pages) before it ships.

Levels:

- `lint`, `validate`, the language server and the MCP server MUST give a finding the same level.
- `--strict` MUST fail on `error` and `warning`, and MUST NOT fail on `advisory` or `info`.
- A file that fails [validation](#validation) MUST stop the command with exit 2 before any object is read.

Allow comments:

- An allow comment MUST name each code and give a reason. Without a reason it has no effect.
- An allowed finding MUST be counted, and listed with its reason in `--json`.

## Definition

### Levels

| Level | Means | `lint` prints it | Fails `lint --strict` |
|-------|-------|------------------|------------------------|
| `error` | The rule cannot work. | yes | yes |
| `warning` | Something is wrong, and there is a fix. | yes | yes |
| `advisory` | Worth doing. The team decides. | yes | no |
| `info` | A question for the author or their coding agent. | with `--verbose` | no |
| `off` | Not reported and not counted. | no | no |

`advisory` is new. Generated pipelines run `lint --strict`, so until now everything a team saw in a pull request could also block it. In a pull request an `advisory` finding is annotated like a warning. In SARIF its level is `note`, with the property `opentide.level` set to `advisory`. The language server sends it as Information, and `info` as a Hint.

`lint` without `--strict` reports and does not fail, as today.

### Groups

| Group | Asks |
|-------|------|
| `reliability` | Can the rule fire, on every event it should? |
| `evasion` | Could an attacker slip past it? |
| `performance` | Does it do more work than it needs? |
| `noise` | Does it match more than its author meant? |
| `triage` | Does the alert help whoever gets it? |
| `tests` | Does the rule have tests? |
| `hygiene` | Is the file complete, current and in its place? |
| `portability` | Will it still mean the same elsewhere, or after an upgrade? |

A group is a name in the settings, nothing more. `--check` keeps its meaning: it selects what runs. The checks are the five of today and two new ones, `rules` (what the rule file says outside its query) and `tests`. Another specification MAY add a check with its lints; it then extends this list and the catalogue's `check` key. Until then its name is an unknown key, and its codes are unknown codes.

### The catalogue

Each `[[lints]]` entry of `lints/catalogue.toml`:

| Key | Values |
|-----|--------|
| `code` | The stable code. It is never the name of a group. |
| `group` | One of [Groups](#groups) |
| `check` | `filenames`, `metadata`, `recommended`, `placeholders`, `queries`, `rules` or `tests` |
| `level` | The default level |
| `cases` | Optional: a list of `{ when, level }`. `when` is a sentence. A finding of that case starts from this level instead |
| `yields_to` | Optional: the codes that are reported instead when they find the same mistake at the same place |
| `judged` | `block`: a finding belongs to one platform block. `object`: to the whole object. `workspace`: it is reported once for the workspace, with the places it was found |
| `needs` | A list of `rule` (the file), `query` (the syntax tree), `mir`, `visibility`, `snapshot` and `tenant`. The lint runs when all are there |
| `rfc` | The RFC that defines the lint, or `shipped` when opentide reports the code today |
| `summary` | One sentence |

An implementation adds an entry for each remaining code of its analysis engine. A code that depends on a version, or is about something deprecated, is `portability`, and one with no better group is `reliability`. A test MUST fail while one is missing.

### The file

`lint.toml` is one of the files of [configuration](configuration.md#overridable-configuration-files), and every key is optional.

| Table | Keys |
|-------|------|
| `[codes]` | `<code or group> = "<level>"` |
| `[<check>]` | `enabled`, `severity` (a level other than `off`, for every finding of the check) and `codes` |
| `[<check>.codes]` | `<code> = "<level>"`, for codes of that check. Another way to write the same entry of `[codes]` |
| `[filenames]`, `[metadata]` | also `style`, `pattern` and a table per kind, and `required`, as today |
| `[queries]` | also `max_runtime`, a duration: the budget of `query_slow_measured`. Unset, that lint reports nothing and is listed as [skipped](#findings) |
| `[[overrides]]` | `name`, `conditions`, `codes`, `allow` |

**`[[overrides]]`** sets levels for some objects:

| Key | Type | Required | Meaning |
|-----|------|----------|---------|
| `name` | string | yes | Unique in the file. The report prints it. |
| `conditions` | table | yes | When the entry applies. |
| `codes` | table | yes | `<code or group> = "<level>"`, at least one. |
| `allow` | boolean | no | `false`: an [allow comment](#allow-comments) does not remove a finding of these codes on these objects. It holds until a later entry that also names the lint and applies sets `allow` again. |

**`conditions`** has the shape and the names it has in [backtest](backtest.md#the-budget-file) and [`[[modifiers]]`](modifiers.md#guard-conditions). Each value is a non-empty list:

| Key | Matches |
|-----|---------|
| `kinds` | The object is a `threat`, `objective` or `rule`. |
| `paths` | The object's path from the workspace root, with `/` between folders. See [Path patterns](#path-patterns). |
| `objective_priority` | The `priority` of an objective the rule is linked to, or of the objective itself, compared as written. A priority is free text, so a value that no objective has is no fault: the condition matches nothing. |
| `platforms` | The block's platform. |
| `tenants` | A tenant the block deploys to. |
| `severity` | The block's alert severity, as [backtest](backtest.md) reads it: `Informational`, `Low`, `Medium`, `High`, `Critical`. |
| `status` | The block's own status. |
| `flags` | A flag of the block. |
| `uses` | What the block's query does: `aggregate`, `threshold`, `join`, `sequence` or `baseline`. |

- An entry applies when every key it sets matches. A key matches when one of its values does.
- A key the object does not have does not match. A threat has no severity, so an entry with `severity` never applies to one.
- A finding on a block is judged by that block alone. A finding on the whole object is judged block by block, and the entry applies when one block meets every condition.
- A `workspace` finding is judged place by place, each place as a finding on its own block. A place whose level is `off`, or that a comment allows, is left out. The finding goes when fewer places are left than the lint needs: one for a table, two for `query_copied`, more than ten for `splunk_schedule_hotspot`. Its level is the highest of the places left.
- A `workspace` finding is computed over the whole workspace. Under `--changed` or `--file` it is reported only when one of its places is in a selected file. A finding with no object is matched by no entry, and no comment allows it.
- `uses` reads the lowered query: `aggregate` is a `group` or `window`; `threshold` a comparison of an aggregate with a constant; `join` a `join` of two inputs that both read a source; `sequence` a `sequence`; `baseline` a comparison of a row with an aggregate over other rows. While a language does not lower, no value matches, and the entry is listed as [skipped](#findings).

### Path patterns

- `**` is any number of folders, none included. It counts only as a whole part of the path.
- `*` is any run of characters inside one part, and `?` exactly one character, not one byte.
- Every other character stands for itself, `[` included, and letter case counts. `objects/rules/[SEN]*.yaml` matches a file whose name starts with `[SEN]`.
- A pattern that is empty, starts with `/`, or has an empty, `.` or `..` part is `lint_invalid_value`, because it could never match.

### Which level applies

1. Start from the catalogue: the level of the finding's case, else the lint's `level`.
2. The `severity` of the lint's check replaces it.
3. Then `[codes]`: the entry of its group, then the entry of its code.
4. Then every `[[overrides]]` entry that applies, in file order. Within one entry, a code beats its group. The last entry that names the code or its group decides.

This is the order of [backtest](backtest.md#the-budget-file), so it reads top to bottom: broad entries first, specific ones last. A later group setting therefore replaces an earlier code setting. `allow` is taken from the last entry that applies, names the lint and sets it, even when a later entry decided the level. So a mandatory setting stays mandatory until an entry says otherwise.

`opentide lint --plan <file>` prints, for one object, each lint, its level, and the setting it came from:

```text
Encoded PowerShell on sentinel (High, PRODUCTION)
  rule_tests_missing     error     override severe-in-production, no allow comments
  program_name_only      warning   override severe-in-production, no allow comments
  result_recomputed      advisory  [codes] performance
  baseline_includes_row  warning   default
```

### The complete file

```toml
# .opentide/configurations/lint.toml
[codes]
performance = "advisory"          # a group
false_positives_empty = "off"     # one code

[queries]
max_runtime = "60s"

[[overrides]]
name = "imported"
conditions = { paths = ["objects/rules/imported-*.yaml"] }
codes = { hygiene = "info", triage = "info" }

[[overrides]]
name = "drafts"
conditions = { status = ["DEVELOPMENT"] }
codes = { performance = "off", tests = "off" }

[[overrides]]
name = "severe-in-production"
conditions = { severity = ["High", "Critical"], status = ["PRODUCTION"] }
codes = { rule_tests_missing = "error", evasion = "warning", false_positives_empty = "warning" }
allow = false
```

### Layers

`lint.toml` merges like any configuration file: tables key by key. `[codes]` and the `codes` tables of the checks are one table when layers merge, so a later layer replaces a code whichever way it is written. `[[overrides]]` merge by `name`, as `backtest.toml`'s do: an entry replaces the one of the same name whole and keeps its position, and a new entry goes after all the others, in the order of its file.

`lint` reads the file of the checkout it runs in, a pull request's own changes included. A team that wants a second pair of eyes on it puts `lint.toml` under `CODEOWNERS`.

### Validation

| Code | Level | When |
|------|-------|------|
| `lint_unknown_key` | error | A table, key or condition the tables above do not have |
| `lint_invalid_value` | error | A file that is not TOML, or a value of the wrong type or out of range, or a path pattern that could never match |
| `lint_unknown_code` | error | A name that is no group and no code of `opentide explain`, with the nearest one; or a code under another check's table |
| `lint_code_without_effect` | warning | A code that only `validate` reports. It loads, as today, and changes nothing |
| `lint_unknown_selector` | error | A condition names a platform, tenant, status, severity, kind or use that does not exist |
| `lint_missing_key` | error | An override without `name`, `conditions` or `codes`, or with empty `codes` |
| `lint_empty_conditions` | error | An override whose `conditions`, or a list in it, is empty |
| `lint_duplicate_name` | error | Two overrides with one `name` in one file |
| `lint_code_twice` | error | One file sets a code in `[codes]` and again in its check's `codes` |

A retired code stays accepted with a warning that names its replacement, or says that there is none, as today. When a lint [replaces](#pages) another, a setting on the old code applies to the new one until the next major version, in the old code's language or platform only:

- In one table, a setting on the new code wins over one on an old code.
- Of several old codes in one table, the most severe level wins, and a warning names the entry to write.
- An allow comment on an old code counts for the new one.
- `lint_code_twice` does not apply between an old code and its new one.
- While a language does not lower, the old code is still reported there, with its own setting.

### Allow comments

```yaml
query: |  # opentide:allow exclusion_attacker_controlled -- only the Terraform role can call this API
  event.action: "DisableEbsEncryptionByDefault" and not user_agent.original: (*Terraform*)
```

- The form is `# opentide:allow <code>[, <code>…] -- <reason>`. Groups are not accepted.
- At the end of a line, it covers that line. On a line of its own, it covers the next line that is not blank and not a comment.
- When the covered line is the key of a block scalar (`query: |`), it covers the whole text below it.
- Only a comment of the YAML file, as a YAML parser finds it, is an allow comment. A `#` inside a quoted or a block scalar is text, so an allow comment never reaches a platform.
- A comment on any other key covers the key's line, not what is nested below it.
- It removes findings of its codes that point at a line it covers, at every level, unless the finding's `allow` is `false`.
- A `workspace` finding is allowed place by place.
- When two findings of one code share a line, each is judged by its own `allow`.
- `--fix` changes nothing that a comment allows.

A finding about something absent needs a line too. A missing key is reported at the nearest key that is there and would hold it: `configurations.<platform>` for a block, the file's first key for an object. A finding about the file's name is reported at the `name` line.

| Code | Level | When |
|------|-------|------|
| `allow_reason_missing` | warning | No code or no reason. The finding stays. |
| `allow_code_unknown` | warning | The code does not exist. |
| `allow_unused` | info | The comment covers no finding of that code. Not reported when the lint did not run: it is `off`, left out by `--check`, or skipped. |

### Findings

A finding in `lint --json` keeps the keys it has today and gains `group`, `level_from` and `assumes`:

| Key | Value |
|-----|-------|
| `severity` | The level: `error`, `warning`, `advisory` or `info` |
| `group` | The lint's group |
| `level_from` | The setting that decided, as `--plan` prints it. For a case of the catalogue, `default: <when>` |
| `assumes` | What the lint took for granted, as sentences: `user_agent.original is written by the caller`. Empty when nothing |

`skipped` lists what could not be judged, so that silence is never taken for a pass:

```json
{ "codes": ["result_recomputed", "query_never_matches"], "platform": "sysdig", "needs": "mir", "reason": "Falco queries do not lower yet", "blocks": 12 }
```

There is one entry per platform and missing need, and one per `[[overrides]]` entry whose `uses` could not be judged, with its `name`. `blocks` counts the platform's blocks that were read. The text output prints them with `--verbose`. They never change the exit code.

`query_slow_measured` is always there while it is on, because `opentide lint` asks no tenant. Without a `max_runtime` it is one entry with no `platform`, whose `needs` is `max_runtime`. With one, it has an entry per platform, whose `needs` is `tenant`. The `reason` names the commands that measure the platform's queries, or says that the platform reports no run time.

#### Findings of a run on a tenant

`validate query --live` and `backtest` report `query_slow_measured` in `data.lints`, a list with the keys of a finding and:

| Key | Value |
|-----|-------|
| `tenant` | The tenant that ran the query |
| `run_time_ms` | The slowest run the platform reported, in milliseconds |
| `max_runtime_ms` | The budget, in milliseconds |

`lints` is left out when there is nothing to report. A finding changes neither the command's result nor its exit code. A run MUST be left out when the platform reported no time for it. The time an answer took to arrive MUST NOT stand in for it. The page of the lint says [which platforms report one](../lints/pages/query_slow_measured.toml).

`allowed` lists the allowed findings, each with its `reason` and the line of its comment, and `summary` counts them.

An `info` message asks one question. `assumes` lets a coding agent check the premise before it changes the rule or allows the finding.

### Pages

`lints/pages/<code>.toml` is the source of a lint's documentation page. `opentide explain <code>`, the editor and the MCP server show the same text.

| Key | Meaning |
|-----|---------|
| `code`, `title` | The lint, and its name in a few words |
| `why` | What goes wrong, in at most three sentences |
| `how` | How it is found, precise enough to build |
| `fix`, `ignore` | What to do, and when a finding is safe to allow |
| `replaces` | A table of the codes this lint takes over, by language or platform, once that language lowers |
| `sources` | Vendor documentation the lint rests on |
| `credit` | Who the idea comes from, when it is not ours: the work with a link, its authors and its licence. Shown wherever the page is |
| `[[finds]]`, `[[accepts]]` | At least one each: `language`, `text`, `note`. The implementation runs every example as a test |
| `[[evidence]]` | `corpus`, `rules`, `hits`, `read`, `real` and a `note`: what was measured on public rules. A lookup or plain arithmetic says so in the `note` |

The documentation site has a section "Lint rules": a list that filters by group, level and platform, and one page per lint at a stable address. The address is `help` in the finding.

## Relationships

- [configuration.md](configuration.md): where the file is read, and how layers merge
- [validation.md](validation.md): errors, which `validate` reports and no setting lowers
- [mir.md](mir.md): what most lints read
- [evasion.md](evasion.md): the lints of the group `evasion`, from the classes of the [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework) by Nikolas Bielski and Daniel Koifman
- [visibility.md](visibility.md): declared tables and their delay
- [backtest.md](backtest.md): the same `conditions`, merging and order of entries, read by the same code
- [contracts.md](contracts.md): proofs, which settle some findings

## Defaults & overrides

The bundled `lint.toml` sets no level: the defaults are the catalogue's. A file written before this spec keeps its meaning. Only the new codes appear.

| Setting | Default |
|---------|---------|
| `enabled` | `true` for every check |
| `max_runtime` | none |
| `allow` | `true` |

## Examples

| Fixtures | Hold |
|----------|------|
| [fixtures/linting/valid/](../fixtures/linting/valid) | Files that load, a file from before this spec included |
| [fixtures/linting/invalid/](../fixtures/linting/invalid) | One fault each, with its code |
| [fixtures/linting/resolution/](../fixtures/linting/resolution) | A file, objects, and the level of each finding |
| [fixtures/linting/allow/](../fixtures/linting/allow) | YAML files with comments, and which findings stay |
| [fixtures/linting/findings/](../fixtures/linting/findings) | MIR modules and the codes a lint reports on them. `"reference": "not implemented"` marks one that only the real implementation is held to |

`scripts/lint_reference.py` is a small reference reading of this spec that the fixtures run against.

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-24 | Draft ([RFC 0048](../rfcs/0048-linting.md)). |
| 1.1 | 2026-12-24 | Draft. The bar for a new `info` code, a code that is retired without a replacement, and 91 lints: seven that were right too rarely are gone. |
| 1.2 | 2026-12-24 | Draft. `join_drops_rows` speaks only when a test after the join reads a left column that is not a key. |
| 1.3 | 2026-12-25 | Draft. 90 lints: `value_covered` is gone. `test_always_true` leaves a lone wildcard alone, and `query_dead_branch` leaves out values in a list. |
| 1.4 | 2026-12-25 | Draft. `alternative_missing` starts as `info`. A lint on the MIR is skipped for a query that does not lower. |
| 1.5 | 2026-12-25 | Normative: [RFC 0048](../rfcs/0048-linting.md) is accepted. The pages of the [evasion](evasion.md) lints. |
| 1.6 | 2026-12-25 | The page key `credit`, for a lint whose idea comes from other people's work. |
| 1.7 | 2026-12-25 | `lint_unknown_selector` no longer covers `objective_priority`: a priority is free text, so no list says which exist. |
| 1.8 | 2026-12-25 | [`query_slow_measured`](#findings-of-a-run-on-a-tenant): the keys of its finding in `validate query --live` and `backtest`, and its entries under `skipped`. Its page lists the platforms that report a run time and those that cannot. |
