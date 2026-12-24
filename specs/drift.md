---
spec: drift
version: "1.24"
schema_id: drift.policy::1.0
status: normative
supersedes: null
---

# Drift detection

## Summary

What opentide deploys drifts from the repository between deploys, and no push or pull request shows it. `opentide drift` reads each deployed object back from every tenant it deploys to and reports every difference. It only reads. `opentide drift fix` settles what it reports, in a direction chosen for each finding: toward the tenant (a narrowed `opentide deploy`) or toward the repository (an in-place edit of the fields opentide manages).

Drift is a check at a point in time, independent of any deploy: does each tenant still hold what the repository defines? One definition holds for every kind of object: an object is **in sync** on a tenant exactly when the tenant holds what the repository defines for it: every field opentide manages holds the value the repository's next deploy would write there, apart from values the deploy computes at send time. With a correct deploy that is also when the next deploy would change nothing; where a deploy cannot bring a field there (a [deploy defect](#deploy-defects)), drift still reports it. For a rule, the verdict is one function per platform, the platform's **unchanged check**, which compares the held object with the expected one; a **profile** only explains it. A deploy that skips writes it finds unchanged uses the same function, but drift never depends on a deploy reading, or running. Each object on each tenant gets one [state](#states), and an object that was not compared is never reported as in sync.

This spec is the normative text of accepted [RFC 0024](../rfcs/0024-drift-detection.md). The drift policy file, `.opentide/configurations/drift.toml`, has the contract `drift.policy::1.0`. The nightly CI job is specified in [workspace](workspace.md#drift-job) and its options in [configuration](configuration.md#drift-options).

## Requirements

Detection:

- An implementation MUST NOT create, update, enable, disable or delete anything on a tenant while detecting drift, and MUST NOT write to the workspace other than the report `--output` names. Only `opentide drift fix` writes, and only with `--yes`.
- A rule MUST be reported `in_sync` on a tenant only when the tenant holds what the repository defines for it: each field opentide manages holds the value its deploy, run now with the same strategy, would write, apart from values the deploy computes at send time.
- For a platform with a drift read-back, the verdict MUST be that platform's [unchanged check](#the-unchanged-check), called on the expected and held bodies. A deploy that skips a write it finds unchanged MUST decide with the same function, never a second implementation of it. The profile's differences only explain the verdict: on every fixture they MUST be non-empty exactly when the unchanged check rejects.
- The verdict (the unchanged check) and its explanation MUST agree: on every parity fixture, a rule MUST be `drifted` exactly when at least one difference is listed, and every listed difference MUST make it `drifted`. At run time a rejection the profile cannot explain stays `drifted`, with no difference and the note `no_field_identified`: a gap in the profile, never `in_sync`.
- A read's `404` MUST be `missing` only when the answer identifies the rule: its id in the error body, or an id absent from a filtered list that answered. Any other `404` is the route's: `not_reached` for the rest of the tenant. Uncertain is never `in_sync`.
- A platform's deploy not reading before it writes MUST NOT make its rules `unsupported`: a platform with a read-back and parity fixtures is compared, also while a [deploy defect](#deploy-defects) keeps its `drift` capability `no`.
- A platform's read-back endpoint, its not-found signal and the shape of its answer MUST be stated in its platform spec, with a fixture of the answer, before its `drift` capability is `yes`.
- A rule that was not read, or whose platform has no read-back, MUST NOT be reported `in_sync`. It MUST be counted under its own state (`unreadable`, `not_reached` or `unsupported`).
- A tenant **accepts** a strategy when its platform configuration lists it in the tenant's `strategies`. A tenant that does not accept `PREVIEW` alone (it accepts `RELEASE`, or both) MUST be compared with committed objects alone: an inflight shard MUST NOT be applied to it.
- Dry-run placeholders (`<send-time:…>`, `<tenant-read:…>`, `<tenant:…>`) MUST NOT be compared as literal text.
- Each object kind MUST define in sync as "the tenant holds what the repository defines" for that kind, and MUST NOT be reported for a platform until its read and parity fixtures exist. Until then its objects are `unsupported`.
- A platform's `drift` capability MUST be `yes` only once its read-back and parity fixtures have landed and its [deploy defects](#deploy-defects) are fixed.

Reports:

- A report MUST NOT print a field that the platform's profile marks `secrets`. Values MUST be cut at 240 characters. A report MUST print differences only, never whole bodies.
- A `reason` MUST NOT carry the vendor's response text or the request's URL.
- A run that fails for any cause other than drift MUST exit 2, never with drift's exit codes. Exit 1 always means a finished comparison.

Fix:

- A fix toward the tenant MUST write only through `opentide deploy`, narrowed to the objects it fixes.
- A fix toward the repository MUST change only fields that have a reverse mapping, MUST leave the rest of each file byte for byte, and MUST write nothing unless `opentide validate` passes on the result.
- A value the repository cannot express MUST be reported, never written.
- A fix MUST NOT delete an object the repository has not already marked for deletion without `--delete`: on the repository side, a block it removes; on the tenant side, an unmanaged object (not in 1.0), which also needs opentide's ownership marker. A `lingering` object, whose status strategy is already `DELETION`, is deleted by the narrowed deploy as any deploy of it would, with no flag.
- A run MUST NOT write one object both to the tenant and to the repository. An object whose differences resolve to both directions is not fixed at all ([Directions](#directions)).
- Without `--yes`, `opentide drift fix` MUST write nothing.

Policy:

- `drift.toml` MUST contain only the keys of [The drift policy](#the-drift-policy). Two rules that [overlap](#the-drift-policy), a rule that sets a direction its kind does not support, an unknown key and an unreadable file are `drift_policy_invalid`. The check is static, on each layer's file ([Layering](#the-drift-policy)) and the platform registry alone, and the run MUST stop before anything is read from a tenant.

## Definition

### Terminology

| Term | Meaning |
|------|---------|
| **Expected body** | What a deploy would send for a rule to a tenant: the dry run's compiled body, after that tenant's modifiers. |
| **Held body** | What the tenant returns for the rule when it is read by its remote id. |
| **Remote id** | The id the rule has on the tenant: the binding in [deployment state](deployment-state.md) on platforms that assign ids, otherwise the id opentide derives (the uuid, `opentide-<uuid>`, the saved search name). |
| **Profile** | One platform's rules for explaining a difference between an expected and a held body ([Profiles](#profiles)). |
| **Difference** | One path whose values differ: `changed`, `missing` (sent but not held) or `added` (held but not sent), with both values. |
| **Read-back** | A platform's implementation of reading one object by its remote id, with whatever read the platform offers: a single-object `GET`, a list filtered to that id, or a paged list scanned for it. |
| **Unchanged check** | A platform's pure function of an expected and a held body: true exactly when every member opentide manages holds what the repository defines ([The unchanged check](#the-unchanged-check)). |
| **Inflight shard** | `.opentide/inflight/<uuid>.json`, an open pull request's version of an object ([workspace](workspace.md#inflight-preview-shards)). |
| **Object kind** | A class of deployed object with its own definition of in sync, its read and its write-back ([Object kinds](#object-kinds)). |
| **Direction** | How a finding is resolved: `tenant` or `repository` ([Directions](#directions)). |
| **Drift policy** | `.opentide/configurations/drift.toml`: the direction per kind, platform, tenant or field. |
| **Write-back** | A fix toward the repository: an in-place edit of the fields opentide manages. |
| **Reverse mapping** | Per platform and field, how a held value becomes the repository's text: the inverse of what deploy compiles. |

### Scope

In 1.0:

- `opentide drift` over every object the repository deploys, or one kind, platform, strategy or tenant.
- The kinds `rule`, `sysdig_falco_definition`, `sysdig_policy_membership`, `sysdig_policy_name` and `splunk_search_macro` (1.15). A platform is `unsupported` until its read-back and parity fixtures land.
- Inflight reconciliation on tenants that accept `PREVIEW`.
- Directions, the drift policy, and `opentide drift fix`: toward the tenant for every kind deploy can write; toward the repository for the fields with a 1:1 reverse mapping.

Out of 1.0, reserved for a later version:

- **Unmanaged objects**: objects on a tenant that the repository does not hold. Reporting them needs list endpoints and an ownership marker per platform. Import and delete of one are never done in bulk.
- **Other object kinds**: exception lists, notification channels, Carbon Black watchlists as a whole, and Splunk search macros that the repository does not hold.
- **Write-back of fields without a 1:1 reverse mapping**, such as a compiled Sentinel query that a block builds from parts, or a Sysdig rule's expanded condition. They are reported as not expressible.
- **Plugin platforms.** A plugin's `inspect(remote_id)` is optional. A plugin without it is `unsupported`; one with it supplies its profile as data.
- **Compiling with the tenant's reads**, so that placeholder paths compare. In 1.0 a path holding a placeholder is not compared.

Not drift, and not reserved here: **deploy verification**, a deploy reading each rule back right after writing it to prove the write landed. That is a correctness check of the deploy, proposed separately ([specifications#172](https://github.com/opentidehq/specifications/issues/172)); drift is hygiene, at any point in time, whatever the cause of a difference. The two may share each platform's read-back and unchanged check.

### The comparison

A rule is in sync on a tenant exactly when the tenant holds what the repository defines for it, apart from send-time values. Drift asks the platform's unchanged check:

```text
expected = dry_run(rule, tenant)                 # the body deploy would send
held     = read_back(platform, tenant, remote_id)
in_sync  = unchanged(platform, expected, held)   # the platform's unchanged check
diff     = explain(expected, held, profile)      # only when not in_sync
```

- **The verdict.** `in_sync` is the platform's unchanged check. A rule the check accepts is `in_sync` whatever the profile would list, and its differences are not reported. A rule the check rejects is `drifted`.
- **Placeholders first.** Before the check, at every path whose expected value is a [placeholder](#placeholders), the held body's value at that path is copied into the expected body (or the path removed when the tenant holds none). A placeholder inside a string (Splunk's `"<send-time:minute> */2 * * *"`) matches any text in its place, and the rest of the string is compared. A placeholder therefore never makes the check reject, and is never compared as text.
- **Send-time values.** A value the deploy computes when it sends (Carbon Black's report `timestamp`, `<send-time:timestamp>` in the dry run) is not defined by the repository: the platform's check ignores it, and names it.
- **A deploy defect does not hide drift.** The check compares what the repository defines, so a field the deploy fails to write or clear (a [deploy defect](#deploy-defects)) is `drifted` on every run until the deploy is fixed. The platform's `drift` capability stays `no` meanwhile, because `drift fix --to tenant` cannot repair it.
- **The explanation.** For a rule the check rejects, the profile lists the fields that differ. Every listed difference makes the rule `drifted`. If the profile finds no field, the state is still `drifted`: the finding lists no difference and carries the note `no_field_identified`, saying that the next deploy would rewrite the rule and that no differing field was identified. A parity fixture never ends so ([Parity](#the-unchanged-check)); at run time it marks a gap in the profile.
- **Parity.** Each platform with a read-back has a fixture per difference class of [Profiles](#profiles), and a test that, on each, the explanation is non-empty exactly when the check rejects. A change to the deploy's check cannot make drift's verdict wrong, because the verdict is the check. It can only leave a difference unexplained, which the parity fixtures catch.

A raw diff of the request and the response is not drift. A Sentinel deploy sends `queryFrequency: "PT01H00M00S"`; ARM returns `PT1H`, plus an `etag`, `triggerThreshold: 0` and `lastModifiedUtc`. After one portal edit of `enabled`, a raw diff reports six differences and one is drift.

#### The unchanged check

Each platform with a read-back has one unchanged check, a pure function `unchanged(expected, held)`, beside its deploy:

- **It compares what the repository defines.** It is true exactly when every member opentide manages holds what the deploy would write: every member the body sends equals the held one, in the platform's own form (defaults, durations, number forms); every member the block can set that the body omits holds the platform's default, even where the update sets only the members it sends and so cannot clear it (that is a deploy defect, and still `drifted`), unless the platform spec leaves that member to the tenant when the block omits it (Elastic's preserved fields without their table, Google SecOps `runFrequency` and schedule without `run_frequency`, Datadog's keys outside its compared list, Splunk keys the compile never emits and the action parameters its spec names), and each platform spec MUST state those members, by list or by rule; and, where the update replaces the whole object, any other writable member the tenant holds is a difference. Members the platform writes itself (ids, timestamps, counters, send-time values) are ignored, and named.
- **A platform's own disable is a difference.** A held `autoDisabled: true` (Exabeam) or `status: autoDisabled` (Defender) MUST be rejected unless the rule is expected disabled; the difference's path is that member. It is drift, not a deploy defect, and does not hold back the platform's `drift` capability.
- **One function.** A deploy that skips a write it finds unchanged (Sentinel, Elastic, Splunk, Defender, Datadog, Sysdig, Google SecOps, Carbon Black Cloud) MUST skip exactly when this function accepts. A deploy's check that compares a send-time value, or that skips a write the function rejects, is a deploy defect. A deploy that writes without reading (SentinelOne, CrowdStrike, Bitdefender, Graylog, Exabeam, HarfangLab) still has the function, which drift calls; a deploy is not made to read for drift's sake.
- **Uncertain is changed.** Where a member's read form is unknown or differs from what the deploy writes, the check rejects. A false `in_sync` hides drift; a false rejection only rewrites the rule on the next deploy.
- **Held by fixtures.** The parity fixtures below test the function, whichever side calls it.

#### Profiles

A profile is data, declared beside the platform's deploy. It explains a verdict and never decides one:

| Field | Difference it absorbs | Example |
|-------|-----------------------|---------|
| `owned` | Only these top-level keys are compared; the rest belong to the tenant. An owned key the repository does not send must hold its default. | Datadog `filters` and `defaultTags` are the tenant's |
| `server` | Paths the server writes, ignored. `[]` stands for any list index. | ARM `etag`, `systemData`, `properties.lastModifiedUtc`; Kibana `revision`, `updated_at`, `created_by` |
| `default` | A path missing from the expected body equals the platform's default. | Sentinel `triggerThreshold: 0`, `groupByEntities: []`; Kibana `max_signals: 100` |
| `durations` | Compared in seconds. | `PT01H00M00S` = `PT1H`; `P1D` = `PT24H`; Kibana `5m` = `300s` |
| `sets` | Compared as sets of canonical values. | Datadog `tags` |
| `trim_end` | Trailing whitespace ignored in strings. | A query saved from a console with a trailing newline |
| `report_added` | Whether a held field the repository does not send is drift. On for platforms whose deploy replaces the whole rule; off where the tenant owns the rest. | Off for Datadog |
| `secrets` | Paths never printed, compared by value only. | Splunk `action.*` credentials |

Numbers compare by value (`5` = `5.0`). Values the deploy copies from the tenant before writing, such as Kibana `exceptions_list` and `actions`, are copied the same way before comparing.

#### Paths

A difference's `path`, a profile's patterns (`server`, `default`, `durations`, `sets`, `secrets`) and a policy's `fields` share one syntax:

- A path is the sequence of member keys and list indexes from the body's root: keys joined by `.`, an index written `[n]` after its list (`queries[0].query`, `properties.enabled`).
- A key containing `.`, `[`, `]`, `*` or `\` is written with each such character preceded by `\`. An empty key is written `\e`, and `\e` is valid only as a whole key (`a.\e.b`), so the empty key never prints as the root path, which is the empty string. Two different sequences of keys and indexes therefore never print the same path, and a path reads back as exactly one sequence. A string that follows none of these rules (a lone `\`, an unclosed `[`, `\e` beside other characters) is not a path.
- In a pattern, `[]` matches any one list index and `*` matches any one key (`action.*`); an escaped `\*` is the literal key character. A pattern **matches** a path when both have the same number of segments and each segment matches.
- A pattern **covers** a path when it matches the path or one of its prefixes. A profile's `server` and `secrets` patterns and a policy's `fields` apply to every path they cover: `fields = ["queries"]` takes `queries[0].query`, and nothing under a `secrets` path is printed. `default`, `durations` and `sets` apply to the path they match. The root path `""` is not a valid `fields` pattern: it would cover every path.

#### Placeholders

A dry run cannot know some values without a tenant: `<send-time:…>` (computed when the request is sent), `<tenant-read:…>` (read from the tenant first, such as Graylog notification ids resolved from aliases) and `<tenant:…>` (tenant settings). A placeholder, a whole value or part of a string, is not compared in 1.0: the held value stands in for it before the check ([The comparison](#the-comparison)).

A Datadog dry run also shows each rule a query names as `<rule:<uuid>>` ([datadog-1.0](platforms/datadog-1.0.md)). That id is known without a tenant: drift compiles it from the tenant's [deployment state](deployment-state.md), as the deploy does, and compares the whole query. A named rule with no recorded id is a difference on that query. One whose [inflight id record](deployment-state.md#inflight-id-record) does not read, where the run reads those records, makes the rule `unreadable`.

### The expectation

- **Which rules.** Drift runs the dry run of `opentide deploy --all --strategy PREVIEW --strategy RELEASE`, with deprecated rules kept. Each change it lists is one expectation: platform, tenant, uuid, status and action.
- **Present or absent.** An action that deploys expects the rule present and enabled. An action that disables expects what that platform's disable leaves: present and disabled; absent where the platform disables by deleting (Carbon Black Cloud, a Sysdig tuning); and, on a platform whose disable creates nothing for a rule it does not find (Defender, Exabeam, Datadog, Google SecOps, Bitdefender, Graylog, Sysdig, SentinelOne, CrowdStrike), present and disabled or absent, either of them `in_sync`. A HarfangLab YARA rule under `DISABLEMENT` is created or updated as the dry run's body has it, and is expected present so. An action that deletes (status strategy `DELETION`) expects what that platform's deletion leaves: absent, except where the deletion archives.
- **Deletion.** A rule expected absent is in sync when the tenant holds what the platform's deletion leaves. A deletion that archives expects the archived rule. Google SecOps with `deletion = archive`: an archived rule is in sync, a live one `lingering`. With `deletion = delete`: any held rule is `lingering`.
- **Remote id.** On platforms whose tenants assign ids, the binding from [deployment state](deployment-state.md). Elsewhere, the id opentide derives. With no binding, on a platform whose lookup runs without one (HarfangLab YARA), the remote id is the lookup's one candidate when it finds one, and `null` otherwise.
- **No binding.** A rule to deploy whose platform assigns ids and which has no binding on the tenant is `not_deployed`; nothing is read. On a tenant no CI run can create on (a tenant that accepts only `PREVIEW`, on a platform that assigns ids and does not adopt, a deployer plugin: [deployment state](deployment-state.md#deploy-decisions), row 6), the finding carries the note `ci_cannot_create`. On a tenant that accepts only `PREVIEW`, a binding of the [inflight id record](deployment-state.md#inflight-id-record) counts, read after the shard. A rule to disable or delete with no binding is skipped: there is nothing to find. The exception is a platform whose spec defines a lookup that runs with no binding (a HarfangLab YARA file, found by its marker: [harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back)). There the lookup runs for a rule to disable or delete as for one to deploy, and no candidate is `in_sync`. A tenant with no YARA source (neither `yara_source_id` nor `source_id`) is still skipped, since the lookup's candidates must be in that source.
- **Other kinds.** The same dry run gives the other kinds' expectations: the Falco entries it would write per tenant, the policies it would join, and the policy labels of `sysdig.toml`. Their remote ids come from the state file and the binding.
- **Scope.** `--strategy` limits the expectations to the tenants that accept that strategy, as `deploy` does. `--platform`, `--tenant` and `--kind` narrow further.

**Exclusions.** The expected body holds the [exclusions](exclusions.md) that apply on the run's date, read once at its start. An exclusion that expired since the last deploy is therefore drift, with the note `exclusion_expired`. A difference in a field an exclusion compiles into (the query, `filters`, the Sigma condition, `events`, Falco `exceptions`) is `not_expressible` toward the repository while any exclusion applies: the held text is a compiled one, and writing it back would put the exclusion into the rule. It is fixed toward the tenant.

### States

| State | Meaning | Drift |
|-------|---------|:-----:|
| `in_sync` | The tenant holds what the repository defines. | no |
| `inflight` | On a tenant that accepts only `PREVIEW`, the held body matches an inflight shard's version and not the committed one ([Inflight](#inflight)). | no |
| `drifted` | Present, and the platform's unchanged check rejects what it holds (`enabled` included). | yes |
| `missing` | Expected present, and the read answers the platform's own not-found for the object: a `404` is that only when the answer identifies the rule (its id in the error body, or an id absent from a filtered list that answered). | yes |
| `lingering` | Expected absent (`DELETION`, or a disable the platform carries out by deleting), still present. | yes |
| `not_deployed` | No binding on a platform that assigns ids: never deployed, or its state was lost. A HarfangLab YARA file with no binding is looked up by its marker instead ([harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back)). | yes |
| `unreadable` | The tenant answered for this object but refused it (other than refusing the credential), or sent a body that could not be parsed; or a HarfangLab YARA lookup was incomplete or ambiguous; or the rule does not compile for its platform (`rule not compiled (<code>)`), so nothing was read. | not compared |
| `not_reached` | A credential is unset or refused (`401`, `403`), the tenant did not answer, or its route was not found (a `404` that does not identify the rule, such as a missing workspace or Kibana space). The object and the rest of that tenant are not read. | not compared |
| `unsupported` | The platform has no read-back, or the kind has no parity fixtures yet. | not compared |

`drifted` carries its differences. `unreadable` and `not_reached` carry the `reason`, with secrets redacted. A platform that deploys a rule disabled by its own action expects `enabled` as the action says. A tenant's own disable is `drifted` at its own member (Exabeam `autoDisabled`, Defender `status`), and its value is not expressible in a write-back ([Toward the repository](#toward-the-repository)). A rule that does not compile for its platform does not stop the run ([opentide#4223](https://github.com/opentidehq/opentide/issues/4223)): every selected (rule, tenant) pair MUST be either compared or reported, never both and never neither, and a pair not compiled is `unreadable` with the reason `rule not compiled (<code>)`, so the run is never `passed`. A dry run that fails for any other reason stops the run with the cause's own code, exit 2; it is not a state.

### Inflight

The staging job deploys each pull request with `--strategy PREVIEW`, and `inflight_shards` then commits that pull request's objects to `.opentide/inflight/` on the default branch. A tenant that accepts only `PREVIEW` therefore holds the last pull request's version of a rule, which is not the committed object and is not drift.

- **Two expectations on PREVIEW tenants.** For a rule with an inflight shard, drift compiles the rule twice: from the committed object, and from the shard's object, applied with the overlay rule of [workspace](workspace.md#inflight-preview-shards) (a higher `metadata.version`, or an equal one in a wrapped shard). A held body *matches* an expectation when the platform's unchanged check accepts it against that expectation. One that matches the committed expectation is `in_sync`, whether or not it also matches the shard's. One that matches only the shard's is `inflight`: its `differences` are those against the committed expectation, and the finding names the shard's `change.number`, `change.url` and `written_at`.
- **Matching neither is drift.** The finding is `drifted`, with its differences against the committed expectation, and the shard's differences beside them, so an edit made on top of a preview is visible.
- **New rules from a pull request.** A rule that exists only in a shard is expected on PREVIEW tenants and is reported `inflight` when held. On platforms that assign ids, a CI PREVIEW deploy creates or adopts such a rule and records its id in the [inflight id record](deployment-state.md#inflight-id-record), which drift reads after the shard; only on a platform that does not adopt is the create refused (row 6), so those rules do not occur there. Drift never writes the record, and `drift fix` writes it only through the deploy it runs.
- **RELEASE tenants never take a shard.** A pull request's version found on a tenant that accepts only `RELEASE` is `drifted`.
- **Tenants that accept both strategies take no shard** (both listed in `strategies`, or the rule's status strategy is `UNIVERSAL`). They are production tenants for the rule. This is the conservative position: a team that deploys pull requests to its only tenant sees that version as drift.
- **Stale shards.** A shard whose pull request closed without merging stays until `generate inflight prune` removes it, and would hide drift for ever. A shard older than `inflight_max_age`, by `written_at`, is reported as the note `stale_inflight` beside the finding, and its rule is compared with the committed object alone. `inflight_max_age` is a whole number of days, default 14, a top-level key of `drift.toml`.

### The command

```text
opentide drift [--strategy PREVIEW|RELEASE|all]… [--platform P]… [--tenant T]… [--kind K]…
               [--format text|markdown|json] [--output FILE] [--allow-drift]
```

- `--kind` limits the comparison to object kinds: `rule`, `sysdig_falco_definition`, `sysdig_policy_membership`, `sysdig_policy_name`, `splunk_search_macro`. The default is every kind the platforms in scope register.
- `--format markdown` and `--format json` print the report as the whole of stdout, or write it to `--output`.
- `--strategy all` is `--strategy PREVIEW --strategy RELEASE`; with no `--strategy`, every tenant in scope is compared. The nightly job runs one strategy, because it holds one environment's credentials and one deploy lock ([configuration](configuration.md#drift-options)).
- `--output` with `--json` keeps the command's envelope on stdout and writes the report to the file. This is the form CI uses.
- `--allow-drift` reports drift but exits 0, with status `issues` and `failure` null (the envelope carries `failure` exactly when the exit code is not 0), when no object is `unreadable` or `not_reached`. A run with any `unreadable` or `not_reached` object still exits 1, with `drift_incomplete`, even when it also found drift: a run that could not read a tenant is never a pass.

#### Exit codes

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every compared object is `in_sync` or `inflight`. |
| 0 | `skipped` | | Nothing could be compared: every expectation is `unsupported`. |
| 1 | `issues` | `drift_found` | At least one object is `drifted`, `missing`, `lingering` or `not_deployed` (except a `not_deployed` noted `ci_cannot_create`, which is reported and counted but is not drift found). With `--allow-drift`: exit 0, status `issues`, no `failure`. |
| 1 | `failed` | `drift_incomplete` | No drift, but some objects are `unreadable` or `not_reached`. |
| 2 | `failed` | `drift_policy_invalid` | `drift.toml` does not read, holds a key or value this spec does not define, or two of its rules match one field at the same specificity. |
| 2 | `failed` | `usage_*` | A usage error. |
| 2 | `failed` | the cause's own code | Any other failure that kept the comparison from running or its report from being written: the configuration does not load, the dry run fails, `output_not_written`. |

Without `--allow-drift`, `drift_found` takes precedence over `drift_incomplete` (both exit 1). With it, `drift_incomplete` takes precedence. A run whose expectations are all `unsupported`, or that has none, is `skipped`, never `passed`. A `passed` run with any `unsupported` object MUST say so in its message and in the report's title ("423 in sync, 8 not compared").

#### Output

The `--json` envelope's `data`:

```json
{
  "summary": {"objects": 431, "in_sync": 423, "inflight": 3, "drifted": 2, "missing": 0,
              "lingering": 1, "not_deployed": 0, "unreadable": 0, "not_reached": 2, "unsupported": 0},
  "platforms": [{"platform": "sentinel", "supported": true, "kinds": ["rule"], "tenants": ["prod", "staging"]},
                {"platform": "sysdig", "supported": true,
                 "kinds": ["rule", "sysdig_falco_definition", "sysdig_policy_membership", "sysdig_policy_name"],
                 "tenants": ["sysdig-eu3"]}],
  "findings": [{
    "kind": "rule", "platform": "sentinel", "tenant": "prod",
    "uuid": "7f1c…", "name": "Suspicious LSASS access", "status": "PRODUCTION", "expect": "enabled",
    "remote_id": "7f1c…", "state": "drifted",
    "differences": [{"path": "properties.enabled", "kind": "changed", "expected": true, "observed": false,
                     "direction": "tenant", "expressible": true}],
    "inflight": null, "notes": [], "reason": null
  }, {
    "kind": "sysdig_falco_definition", "platform": "sysdig", "tenant": "sysdig-eu3",
    "key": {"kind": "list", "name": "ci_runners", "append": false},
    "remote_id": "7311", "state": "drifted",
    "differences": [{"path": "items", "kind": "changed", "expected": ["gitlab-runner", "buildkite-agent"],
                     "observed": ["gitlab-runner", "buildkite-agent", "jenkins-agent"],
                     "direction": "repository", "expressible": true}],
    "inflight": null, "notes": [], "reason": null
  }]
}
```

`findings` lists every object that is not `in_sync`. Each carries its `kind`. A rule is named by its `uuid`; another kind is named by its own `key`: a Falco entry's `{kind, name, append}`, or a membership's rule uuid and policy id. Each finding carries:

| Field | Meaning |
|-------|---------|
| `state` | One of the [states](#states) other than `in_sync`. |
| `differences` | The fields that differ. Empty for `missing`, `lingering`, `not_deployed`, `unreadable`, `not_reached` and `unsupported`. |
| `inflight` | `null`, or the shard's `number`, `url` and `written_at` for an `inflight` finding, and beside the differences of a `drifted` finding that matched neither. |
| `notes` | Codes that qualify the finding: `stale_inflight`, `no_field_identified`, `ci_cannot_create`, `sysdig_policy_unrecorded` (information, [Object kinds](#object-kinds)), `exclusion_expired` ([The expectation](#the-expectation)), `harfanglab_rule_leftover` ([harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back)). |
| `reason` | For `unreadable` and `not_reached`: the error's class and HTTP status with a fixed message (`refused (HTTP 403)`), `rule not compiled (<code>)`, or a HarfangLab lookup's code. Otherwise `null`. |

Each difference carries:

| Field | Meaning |
|-------|---------|
| `path` | The path of the field. |
| `kind` | `changed`, `missing` or `added`. |
| `expected` | What the repository would send. |
| `observed` | What the tenant holds. |
| `direction` | The direction that would apply under the run's `--to` and the drift policy, or `null` when none applies. |
| `expressible` | Whether a write-back can hold the observed value. `false` for a field whose reverse mapping does not exist. |

The Markdown report has these parts, in order:

1. the line `<!-- opentide-drift -->`, so CI can find the issue it opened before;
2. a title, such as "2 objects out of step", "3 objects could not be read", "tenants in sync" or "423 in sync, 8 not compared";
3. a table per tenant counting each state;
4. a section per state listing its objects by kind, each with a table of the fields that differ and the direction that would apply; a path is printed in code spans with its backticks escaped, since a tenant chooses its keys;
5. a footer saying that nothing was written to any tenant.

### Safety

#### Read-only by construction

The read-back interface has one operation, read one object by its key. Each implementation calls only its connector's read endpoints (a single-object `GET`, or a list read filtered or scanned for the key). A test greps every read-back module for the platform's write calls and fails if one appears.

`opentide drift` holds no writer. `opentide drift fix` lives in its own module, which calls `opentide deploy` for the tenant and the write-back for the workspace. The same test fails if the `drift` command's module reaches either. This is why fix is a subcommand and not a flag.

#### Credentials

Drift uses the tenant's `setup` credentials, as deploy does. A tenant MAY have read-only credentials for drift; 1.0 defines no key for them, and an implementation that offers one SHOULD share it with the other read-only tenant checks. The nightly job maps only the credentials of the platforms in its scope.

#### Redaction

Reports become issues, which everyone who can read the repository can read. A report:

- MUST NOT print paths the profile marks `secrets`;
- MUST cut values at 240 characters;
- MUST print differences only, never whole bodies;
- MUST give a finding's `reason` (for `unreadable` and `not_reached`) as the error's class and HTTP status with a fixed message, or as `rule not compiled (<code>)` or a lookup's code;
- MUST NOT put in any `reason`, a fix row's included, the vendor's response text or the request URL, which carry subscription, workspace, project and principal ids;
- SHOULD redact resource ids that embed account identifiers, such as ARM ids with subscription ids;
- SHOULD redact person identifiers, such as Kibana `created_by`, Datadog `creator` and Defender `createdBy`.

Rule names and queries are already in the repository, so the report adds no new exposure.

#### Fix mode safety

- **Dry run by default.** Without `--yes` it reads, decides and prints what it would do, and writes nothing.
- **Tenant writes are deploys.** Toward the tenant, the only writer is `opentide deploy`, narrowed to the fixed objects. That brings preflight, the write check, `max_changed_rules`, the persistence of deployment state, the CI rules on bindings, and the order of definitions around rules. A fix cannot do what a deploy of the same objects would refuse.
- **Repository writes are reviewed.** The write-back is gated on `opentide validate`. In CI it never commits to the default branch: it pushes a branch and opens a pull request.
- **One direction per object per run.**
- **Deletion needs a flag.** `--delete`, and on the tenant side opentide's ownership marker on the object.

### Platforms

#### Read endpoints

| Platform | Read endpoint | Ownership marker (reserved) | Notes for its read-back |
|----------|---------------|-----------------------------|-------------------------|
| `sentinel` | ARM `GET …/alertRules/{uuid}` | none: the uuid is the resource name | A `404` is `missing` only with ARM's `ResourceNotFound`/`NotFound` and an `error.message` that says `not found` and names the rule id as `'<id>'` or `/<id>'` ([sentinel-1.0](platforms/sentinel-1.0.md#not-found)), any other `404`, and those words under another status, `not_reached` (opentide#3630, opentide#3849); the verdict is `holds`; durations by their seconds; ARM's default trigger; an absent rule is `missing` even when expected disabled ([sentinel-1.0](platforms/sentinel-1.0.md#drift-read-back)) |
| `microsoft_defender` | Graph beta `GET /security/rules/detectionRules/{id}` | `opentide-` id prefix | A `404` naming the rule id is `missing`, any other `404` `not_reached`; members Graph writes itself ignored; tactics as sets; `status: autoDisabled` is `drifted` at `status` ([microsoft-defender-1.0](platforms/microsoft-defender-1.0.md#drift-read-back)) |
| `splunk` | `GET saved/searches/<name>` (Atom) | description line `opentide rule <uuid>` | Booleans as `1`/`0`; the verdict is `SavedSearch::unchanged`; the send-time minute and hour of `cron_schedule` match any value; `action.*` redacted; a rule expected absent is `lingering` if any saved search's description carries its uuid ([splunk-1.0](platforms/splunk-1.0.md#drift-read-back)). A 2.0 block is looked up by `action.opentide.param.rule_id`, and every setting sent is compared ([splunk-2.0](platforms/splunk-2.0.md#drift-read-back)) |
| `sentinel_one` | `GET /web/api/v2.1/cloud-detection/rules?ids=` | none | A list filtered to one id: an empty `data` is `missing`; ids near 1.9e18: never parse as floats |
| `crowdstrike` | `GET /correlation-rules/entities/rules/v1?ids=` | `comment` prefix | One id per call; the rule is the item whose `id` or `rule_id` is the bound id; an id absent from `resources` with `errors` empty or only of `code` `404`, or a `404` naming the id, is `missing`; absent is `missing` even when expected disabled; removed `start`/`end` stay and read `drifted` ([crowdstrike-1.0](platforms/crowdstrike-1.0.md#drift-read-back)) |
| `harfanglab` | `SigmaRule/{uuid}/`, `YaraFile/{id}/` | none; YARA: meta `id` | A Sigma rule by uuid; a YARA file by its binding's id, else by the marker lookup, which drift reads and never records (no candidate is `missing`, or `in_sync` when expected disabled or removed; several or an incomplete lookup is `unreadable`) ([harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back)); members compared per kind, `content` without its final newlines; a Sigma `404` with a JSON `detail` is `missing`; a YARA file is expected as its dry-run body has it |
| `carbon_black_cloud` | watchlist, report, IOC | report title | Watchlist by name, then each report; no per-rule not-found, absent means no report of that title; compares the compiler's deploy body; a disable deletes, so expected-disabled is in sync only when absent ([carbon-black-cloud-1.0](platforms/carbon-black-cloud-1.0.md#drift-read-back)) |
| `elastic` | `GET /api/detection_engine/rules?rule_id=` | tags | Per space; omitted block keys must be empty or Kibana's default; `required_fields[].ecs` ignored; `revision` and `updated_by` as evidence ([elastic-1.0](platforms/elastic-1.0.md)) |
| `sysdig` | rule and policies | none | Disabled means held by no policy deployment state records for it |
| `bitdefender` | `getCustomRulesList` with `type: 1`, paged, scanned for the bound id | `opentide:<uuid>` tag | `type` defaults to exclusions; one listing per tenant per run, never per rule; an id absent from a complete listing is `missing`, a listing that fails on any page is `unreadable` or `not_reached`; held disabled or absent is in sync under a disablement ([bitdefender-1.0](platforms/bitdefender-1.0.md#drift-read-back)) |
| `graylog` | `GET /api/events/definitions/{id}` | `opentide.<uuid>` tag (7.2+) | A `404` whose `message` is `Event definition <id> doesn't exist` is `missing`, any other `404` and `403` `not_reached`; the bare `EventDefinitionDto`; tenants below 7.2 read `drifted`; notification aliases need a tenant compile ([graylog-1.0](platforms/graylog-1.0.md#drift-read-back)) |
| `exabeam` | `GET /correlation-rules/v2/rules/{id}` | description line | A `404` whose `errors[]` names the id is `missing`; `autoDisabled: true` is `drifted` at `autoDisabled`; 100 requests a minute ([exabeam-1.0](platforms/exabeam-1.0.md#drift-read-back)) |
| `google_secops` | rule and its `RuleDeployment` | none | Rule `?view=FULL` and `/deployment` by the recorded id; latest revision only, never `revisionId`; a `404` is `missing` only when `error.message` names the rule id; an archived rule is in sync under `deletion = archive` ([google-secops-1.0](platforms/google-secops-1.0.md#drift-read-back)) |
| `datadog` | `GET /api/v2/security_monitoring/rules/{id}` | `opentide_uuid:` tag | Owned keys only; tags as a set; a `404` is read without its body and falls back to the organisation's rule list (100 per page, at most 1000 pages, once per tenant per run): absent from the complete list is `missing`, in sync under a disablement or a deletion; present despite the `404`, or a failed or over-cap list, is `not_reached`; `isDeleted: true` is absent (opentide#3630); `isEnabled` alone under a disablement ([datadog-1.0](platforms/datadog-1.0.md#drift-read-back)) |

#### Deploy defects

A deploy defect is a field the deploy never repairs: its write leaves the field as the tenant holds it, or its own check skips a write the unchanged check rejects. Drift reports it on every run, because a redeploy does not repair it, and `drift fix --to tenant` cannot either; each is listed here and keeps the platform's `drift` capability `no` until it is fixed. They are implementation issues, not spec changes:

| Platform | Defect |
|----------|--------|
| `splunk` | Fixed ([opentide#3579](https://github.com/opentidehq/opentide/pull/3579)): `SavedSearch::unchanged` treats a search disabled by hand as a change, and the update sends `disabled = false`. |
| `splunk` | Fixed ([opentide#3607](https://github.com/opentidehq/opentide/pull/3607)): in `current` scheduling the deploy's check ignores the send-time minute and hour of `cron_schedule`, as drift does. |
| `splunk` | Fixed ([opentide#3610](https://github.com/opentidehq/opentide/issues/3610); [opentide#3612](https://github.com/opentidehq/opentide/pull/3612), [opentide#3840](https://github.com/opentidehq/opentide/pull/3840), [opentide#3847](https://github.com/opentidehq/opentide/pull/3847), [opentide#3856](https://github.com/opentidehq/opentide/pull/3856)): a setting the compile can emit and the block omits is restored to its default where the tenant holds another non-empty value, and an enabled action's omitted parameter to the tenant's `alert_actions` value ([splunk-1.0](platforms/splunk-1.0.md#drift-read-back) 1.4). |
| `microsoft_defender` | Fixed ([opentide#3581](https://github.com/opentidehq/opentide/pull/3581)): an update sends `recommendedActions: ""` when the block sets no recommendation. |
| `crowdstrike` | Fixed ([opentide#3578](https://github.com/opentidehq/opentide/pull/3578)): an update sends removed tactics and techniques as `""`; PATCH drops nulls, so they stayed. Open: removed `start`/`end` stay, because PATCH drops nulls ([opentide#3580](https://github.com/opentidehq/opentide/issues/3580)). |
| `sentinel` | Fixed (opentide `0932dac`, 2026-12-11): the unchanged check rejects held members the body no longer sends, and ARM's PUT is a create-or-replace. Fields the repository no longer sent were kept. |
| `elastic` | Fixed ([opentide#3582](https://github.com/opentidehq/opentide/pull/3582)): with an `actions` or `exceptions` table, a field it no longer sends is not copied back, so the `PUT` drops it and the check sees the difference. |
| `elastic` | Fixed ([opentide#3611](https://github.com/opentidehq/opentide/pull/3611), was [#3600](https://github.com/opentidehq/opentide/issues/3600)): omitted block keys must be empty or Kibana's documented default (`max_signals` 100, `interval` 5m, `from` now-6m, `to` now); Kibana's `required_fields[].ecs` is ignored; a top-level `false` is not empty. |
| `harfanglab` | The 1.7 fix ([opentide#3583](https://github.com/opentidehq/opentide/pull/3583), a YARA file created with the uuid as its `id`) did not hold: the tenant assigns the id and ignores the one sent ([opentide#4194](https://github.com/opentidehq/opentide/issues/4194)). [harfanglab-1.0](platforms/harfanglab-1.0.md#yara-files) 1.18 adopts the file and records the create answer's id. |
| `carbon_black_cloud` | Fixed ([opentide#3619](https://github.com/opentidehq/opentide/issues/3619)): rules sharing a report overwrote its description, so they could never all be in sync. Reports are no longer shared: each rule is its own report, holding its IOC alone ([carbon-black-cloud-1.0](platforms/carbon-black-cloud-1.0.md) 1.4). |

A platform's `drift` capability is `yes` only once its read-back and parity fixtures have landed and the defects on its row are fixed ([platforms](platforms/index.md#platform-capability-matrix)).

### Object kinds

#### What a kind defines

Rules are one kind of deployed object. A platform registers each kind it deploys, with:

| Part | What it is |
|------|------------|
| **Key** | How one object of the kind is named on a tenant, and how the repository names it. |
| **Expected** | What the next deploy would send for it, from the dry run. |
| **Held** | Its read from the tenant, by the remote id deployment state records. |
| **In sync** | When the tenant holds what the repository defines: the kind's unchanged check, the one the deploy uses where it skips unchanged writes, with parity fixtures. |
| **Directions** | Which of `tenant` and `repository` the kind supports. |
| **Reverse mapping** | For each field, the repository text a held value writes back to, or "not expressible". |

The states apply to every kind. `missing`, `lingering` and `not_deployed` mean the same for an entry or a membership as for a rule.

#### The starting kinds

| Kind | Platform | Key | In sync when | Read | Directions |
|------|----------|-----|--------------|------|------------|
| `rule` | every platform with a read-back | the rule's uuid | the platform's unchanged check, explained by its profile | the platform's read endpoint | both |
| `sysdig_falco_definition` | `sysdig` | `{kind, name, append}` on a tenant, as the state file `.opentide/states/sysdig-falco/<tenant>.json` keys it | the entry's own condition (trailing white space ignored) or items (in order) equal those the enabled entry of `platforms/sysdig.toml` for that tenant would send ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#lifecycle)) | `GET /api/secure/falco/macros/{id}` (lists likewise) | both |
| `sysdig_policy_membership` | `sysdig` | a rule's uuid and a policy id, on a tenant | reconcile would join and leave nothing: each desired policy holds the rule, and no policy that deployment state records for it, and that is no longer desired, still holds it. For a `DISABLEMENT`, no policy of `recorded` ∪ `desired` (desired computed as for an active status) holds it, since the disable leaves them all ([sysdig-1.1](platforms/sysdig-1.1.md#reconcile)) | `GET /api/v2/policies/{id}`, its `ruleNames` | both |
| `sysdig_policy_name` | `sysdig` | a policy id of `tenants.setup.policies` | the policy's name on the tenant equals the `name` label in `sysdig.toml` (`sysdig_policy_renamed`) | `GET /api/v2/policies/{id}` | `repository` only: opentide never renames a policy |
| `splunk_search_macro` | `splunk` | `{app, name, arity}` on a tenant, as the state file `.opentide/states/splunk-macros/<tenant>.json` keys it | the stanza's `args`, `definition`, `iseval`, `validation`, `errormsg`, `description` and `sharing` equal those the enabled entry of `platforms/splunk.toml` for that tenant would send, under the deploy's own unchanged check ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#unchanged)) | `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>`, the stanza `name` or `name(<arity>)`; a `404` `Could not find object id=<stanza>`, or an entry of another app, is `missing` | both |

- **Falco definitions are per tenant.** One entry of `platforms/sysdig.toml` may name several tenants. Its finding is per tenant, and a write-back that would change the entry for one tenant only is not expressible: 1.0 has no split of an entry.
- **Splunk search macros are per tenant too**, like Falco definitions: one finding per tenant an entry names, and a write-back that would change the entry for one tenant only is not expressible. A recorded macro with no enabled entry is retirable, not drift: the note `splunk_macro_retirable`, and only a full run with `--retire-definitions` deletes it ([deployment](deployment.md#retiring-splunk-search-macros)).
- **A membership is not a rule.** A rule whose body is in sync but which a policy no longer holds is `in_sync` as a `rule` and `drifted` as a `sysdig_policy_membership`. A membership a person added by hand, which deployment state does not record, is not drift. Deploy leaves it alone and warns `sysdig_policy_unrecorded`, and drift reports it as the note `sysdig_policy_unrecorded`, information and not a finding.

#### Adding a kind

A kind is added by registering it for a platform, with the parts above, parity fixtures for its in sync, and reverse fixtures for each field it writes back. It is reported only once those exist. Until then, its objects are `unsupported`, never `in_sync`.

### Directions

| Direction | The truth | Resolution |
|-----------|-----------|------------|
| `tenant` | the repository | The tenant is realigned with the repository: a narrowed deploy of the drifted objects ([Toward the tenant](#toward-the-tenant)). |
| `repository` | the tenant | The workspace is updated to hold what the tenant holds: a write-back ([Toward the repository](#toward-the-repository)). |

A finding with no direction is only reported. That is the default: without `--to` and without a drift policy, `drift fix` changes nothing and lists every finding as having no direction.

#### The drift policy

`.opentide/configurations/drift.toml` (contract `drift.policy::1.0`) sets the direction ahead of the run:

```toml
default = "report"                 # report | tenant | repository

[[policy]]
kind = "rule"                      # the repository wins for every rule …
direction = "tenant"

[[policy]]
kind = "rule"                      # … except a Splunk search tuned by hand in production
platform = "splunk"
tenant = "splunk-prod"
fields = ["search"]
direction = "repository"

[[policy]]
kind = "sysdig_falco_definition"   # the Sysdig console is where the macros are tuned
direction = "repository"

[[policy]]
kind = "sysdig_policy_name"
direction = "repository"
```

| Key | Type | Required | Meaning |
|-----|------|:--------:|---------|
| `default` | string | no | `report`, `tenant` or `repository`. The direction of a difference no rule matches. Default `report`. |
| `inflight_max_age` | integer | no | Days after which an inflight shard is stale ([Inflight](#inflight)), at least 1. Default 14. |
| `[[policy]]` | array of tables | no | The rules below. |
| `policy.kind` | string | yes | An [object kind](#the-starting-kinds). |
| `policy.platform` | string | no | A platform identifier of the registry (plugins included), exactly as `--platform` takes it. Narrows the rule. |
| `policy.tenant` | string | no | A tenant name, not empty. Narrows the rule. Not checked against the tenants configured. |
| `policy.fields` | array of strings | no | Path patterns ([Paths](#paths)), at least one, none the root path `""`. Narrows the rule. A `fields` rule never matches a finding that carries no field (`missing`, `lingering`, `not_deployed`, a drifted object noted `no_field_identified`); such a finding falls through to the rules without `fields` (tenant, then platform, then kind alone), then `default`. |
| `policy.direction` | string | yes | `report`, `tenant` or `repository`. |

- **Matching.** Each difference takes the direction of the most specific rule that matches it. Specificity is, highest first: `fields`, then `tenant`, then `platform`, then `kind` alone, then `default`. A rule's specificity is that of the highest of the narrowing keys it sets. This order, fields over tenant over platform over kind, is the 1.0 position.
- **Overlap.** Two rules overlap when they have the same specificity and could match one difference: the same `kind`; for each of `platform` and `tenant`, unset in either rule or equal in both; and, at the `fields` level, a pattern of one and a pattern of the other that both cover some path (one is segment by segment compatible with a prefix of the other, where a key is compatible with an equal key or `*`, and an index with `[]`; `items[]` overlaps `items[0]`, `a.*` overlaps `a.b`, `queries` overlaps `queries[0].query`). Overlapping rules are `drift_policy_invalid`, decided on each layer's file before anything is read from a tenant; the fault names both rules' `[[policy]]` tables.
- **Kinds that support one direction.** A rule that sets `tenant` for `sysdig_policy_name` is `drift_policy_invalid`. A `default` that a kind does not support is not an error: that kind's findings have no direction.
- **Unknown keys and bad values.** An unknown key, a value of the wrong type, a `direction` or `default` that is not `report`, `tenant` or `repository`, a missing `kind` or `direction`, an `inflight_max_age` below 1, a `platform` the registry does not have (names are exact, so `Splunk` is not `splunk`), a kind that exists only on one platform narrowed to another (`sysdig_policy_name` with `platform = "splunk"`), an empty `platform`, `tenant` or `fields`, a root-path pattern `""`, and a file that does not read (not UTF-8, not TOML, not readable) are `drift_policy_invalid`, in `drift` and `drift fix` (exit 2), and in `opentide validate` ([validation](validation.md#drift-policy)). Every fault names the file it is in and, where the file has one, the line and column of the key at fault in that file.
- **Layering.** `drift.toml` merges like any file of `.opentide/configurations/`, in the merge order of [configuration](configuration.md#merge-layers): the client workspace, then the parent instance, which wins. A later layer's `default` and `inflight_max_age` replace an earlier one's, and a later layer's `[[policy]]` array replaces the earlier layers' array whole (arrays replace); a layer that sets no `policy` keeps the earlier array. Each layer's file MUST pass every check of this section on its own (because arrays replace whole, the merged policy then passes them too); the merged policy is the one applied. Without any `drift.toml`, the policy is `default = "report"` with no rules.
- **Large values.** An implementation MUST NOT overflow on a large `inflight_max_age`: a span of days it cannot represent is treated as longer than any shard's age (never stale).
- **The run wins.** `drift fix --to tenant|repository` sets the direction for the whole run and ignores the policy's directions; the policy's `inflight_max_age` still applies, and a policy that is `drift_policy_invalid`, whether it does not read or its rules overlap, still stops the run. `--to report` lists without fixing: every entry of `data.fixes` has `direction: null`, `action: report` and `result: reported`. `--only` with `--to report` is a usage error. A `--to` a kind does not support leaves its findings unresolved (`drift_unresolved`).
- **Missing, lingering and not deployed** take the direction of the object's kind, platform and tenant. No field applies to them.
- **One direction per object.** An object is fixed in the direction its differences resolve to, ignoring those that resolve to `report`, which stay reported. When its differences resolve to both `tenant` and `repository`, nothing is fixed for that object (`result: conflict`). A drifted object with no difference identified (`no_field_identified`) takes the direction of its kind, platform and tenant; toward the repository it is `not_expressible`.
- **`report` is no direction.** A rule's `direction = "report"`, and `default = "report"`, give a difference the JSON `direction` `null`.

### Fix mode

```text
opentide drift fix [--to tenant|repository|report] [--strategy …]… [--platform P]… [--tenant T]… [--kind K]…
                   [--only tenant|repository] [--delete] [--yes] [--format text|markdown|json] [--output FILE]
```

`drift fix` runs the comparison of `opentide drift` first, then resolves each finding in its direction. `--only tenant|repository` resolves only the findings whose direction is that one, and lists the others with `result: excluded`, which does not make the run `drift_unresolved`; the nightly job uses `--only repository`, so that it never deploys. `--select KEY` (import of an unmanaged object) is reserved for a later version and is a usage error in 1.0. It is a separate subcommand, not a flag on `drift`, so that `opentide drift` holds no writer. Without `--yes` it is a dry run: it prints, per finding, the direction and the action it would take, and writes nothing.

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every finding was resolved, or nothing drifted. |
| 0 | `planned` | | A dry run (no `--yes`) in which every finding has a planned action: the plan is printed, nothing is written. The dry run applies the write-back to a copy of the workspace and runs the validate gate, so it can end `drift_fix_invalid`. |
| 0 | `skipped` | | The comparison was `skipped`: nothing could be compared. |
| 0 | `passed` | | `--to report`: every finding is listed and none is fixed, as `opentide drift` would report them, but without drift's exit 1. A run with an `unreadable` or `not_reached` object is still `drift_incomplete`. |
| 1 | `issues` | `drift_unresolved` | Some findings had no direction, or held a value the repository cannot express or could not write (two findings writing one field), or a fix did not start (`not_attempted`). Everything else was resolved (or planned). |
| 1 | `failed` | `drift_fix_failed` | A deploy or a write-back failed. What landed is reported, and the rest is left as it was. |
| 1 | `failed` | `drift_fix_invalid` | The write-back would fail `opentide validate`. Nothing was written to the workspace, and no deploy started. |
| 1 | `failed` | `drift_incomplete` | Some objects could not be read, so they were neither compared nor fixed. |
| 2 | `failed` | `usage_*`, `drift_policy_invalid` | A usage error, or a policy that is `drift_policy_invalid`. |
| 2 | `failed` | the cause's own code | Any other failure that kept the comparison from running or the report from being written. |

When more than one applies, the first of `drift_fix_failed`, `drift_fix_invalid`, `drift_incomplete`, `drift_unresolved` wins.

The `--json` envelope's `data` holds the `summary`, `platforms` and `findings` of the comparison, and `data.fixes`, one entry per finding that is `drifted`, `missing`, `lingering` or `not_deployed`, in the order of `findings`. An object that is `in_sync`, or a finding that is `inflight`, needs no fix and has no entry. A finding that was not compared has no entry either: an `unreadable` or `not_reached` one makes the run `drift_incomplete`, and an `unsupported` one is counted as in `opentide drift`:

| Field | Meaning |
|-------|---------|
| `kind`, `key`, `platform`, `tenant`, `state` | The finding's own. A rule carries `uuid` as its key. |
| `direction` | `tenant`, `repository` or `null`. |
| `action` | One of `deploy`, `write_back`, `delete`, `import` or `report`. |
| `result` | One of `planned`, `applied`, `failed`, `not_expressible`, `no_direction` (no rule or `--to` gives it a direction), `conflict` (its differences resolve to both directions; nothing is fixed), `reported` (the direction applies, but 1.0 only reports this state: see [Missing, lingering and unmanaged objects](#missing-lingering-and-unmanaged-objects); or the run is `--to report`), `not_attempted` (its deploy or write-back did not start: see [Toward the tenant](#toward-the-tenant) and [Order](#toward-the-repository)) or `excluded` (`--only` leaves its direction out). `no_direction`, `conflict`, `not_expressible`, `reported` and `not_attempted` make the run `drift_unresolved`, except under `--to report`; `excluded` does not. |
| `files` | For a write-back: the files it changed (or, in a dry run, would change), and the paths in each. A partly expressible finding is `not_expressible` and still lists what it writes ([Toward the repository](#toward-the-repository)). |
| `reason_code` | For `not_expressible`, `reported`, `failed` and `not_attempted`: a stable `snake_case` identifier of why, which the implementation defines and documents (for example `compiled_from_parts`, `shared_block`, `version_dependent`). Consumers group on it. When several fields of one finding are refused, it is the code of the first in the order of the finding's `differences`. Otherwise `null`. |
| `reason` | Beside `reason_code`: a sentence for a person. For `not_expressible` it names every refused field, except that a field at a path the profile marks `secrets` is counted, never named; for `reported`, `failed` and `not_attempted` it states the cause. It follows [Safety](#safety): never the vendor's response text, the request URL, or a path or value the profile marks `secrets`. Otherwise `null`. |

A member that is `null` may be left out, except `direction`, which every entry carries.

A tenant fix carries the deploy's own rows for the objects it sent.

```json
{"fixes": [{"kind": "rule", "uuid": "7f1c…", "platform": "sentinel", "tenant": "prod", "state": "drifted",
            "direction": "tenant", "action": "deploy", "result": "planned"},
           {"kind": "sysdig_policy_name", "key": {"policy_id": "42"}, "platform": "sysdig", "tenant": "sysdig-eu3",
            "state": "drifted", "direction": "repository", "action": "write_back", "result": "planned",
            "files": [{"path": ".opentide/configurations/platforms/sysdig.toml", "paths": ["tenants.setup.policies[0].name"]}]}]}
```

#### Toward the tenant

A fix toward the tenant is `opentide deploy` of exactly the drifted objects, with the strategy that deploys to that tenant ([deployment](deployment.md#narrowed-deploys)):

- rules, by `--uuid`;
- Falco definitions, by their key on the tenant;
- Splunk search macros, by their key `{app, name, arity}` on the tenant;
- a membership, by the rule's uuid on that tenant. Reconcile joins and leaves what is missing.

A deploy can send more than its own object: a rule sends the Falco entries it names, and a field of the rule or its block feeds every tenant it is deployed to. The objects a deploy sends are those its own plan sends to its tenant: what the dry run of that deploy would list, never an estimate. In any run that deploys, a deploy starts only if each object it sends besides its own is, in this run, `in_sync`, `inflight`, sent by a deploy of this run that starts, or written back whole by its write-back. In a dry run, "starts" and "written back" are what the plan holds: the deploys it plans and the write-back on the gate's overlay. An object is sent whole, so a partly expressible one does not qualify. Otherwise the deploy does not start: its fix is `not_attempted` with a `reason_code` such as `definition_unresolved` (the object's own finding is `excluded`, `no_direction`, `conflict`, `not_expressible` or `reported`) or `not_compared` (`--kind` left the object's kind out, or it is `unreadable`, `not_reached` or `unsupported`), and the tenant keeps what it holds. Without this, a rule deploy would overwrite a tuned Falco macro that the policy sends to the repository, under `--only tenant` or `drift fix --kind rule`. The dry run marks the same fixes `not_attempted` as the run with `--yes` would ([Order](#toward-the-repository)).

Everything deploy does applies: preflight, the write check, the order of definitions around rules, `max_changed_rules`, and the refusal to create in a run that cannot keep its id. A narrowed deploy never deletes a definition, so a `lingering` definition is deleted only by a full run, which `drift fix` names and does not start itself. A `lingering` rule is deleted with no flag, since its status already asks for it (`DELETION`, or a disable the platform carries out by deleting): the repository asked for it, and the deploy would delete it anyway. A `missing` object is created under the same rules as any create (under `DISABLEMENT`, only where the platform's disable creates); a `not_deployed` one is reported. The flag or interface by which a narrowed deploy selects a definition is not part of this spec.

#### Toward the repository

A write-back edits the workspace so that the next deploy would send what the tenant holds:

- **Only managed fields.** It changes only fields that have a reverse mapping, the inverse of what deploy compiles, per platform and field. Each reverse mapping has fixtures: a held value, the text the mapping writes for it, and a test that compiling that text yields a value equal to the held one under the field's comparison. The 1:1 fields of 1.0:

  | Kind | Fields | Written to |
  |------|--------|------------|
  | `rule` | the query or condition, severity | the platform block of the rule's object (`configurations.<platform>`), or the rule's shared field where the platform compiles from it |
  | `sysdig_falco_definition` | a macro's condition, a list's items | the entry of `platforms/sysdig.toml` for that tenant |
  | `sysdig_policy_membership` | the policy ids the rule is in | the block's `policies`, when the block sets them |
  | `sysdig_policy_name` | the policy's name | the `name` label of its `[[tenants.setup.policies]]` table in `platforms/sysdig.toml` |
  | `splunk_search_macro` | `definition`, `args` (a TOML array), `iseval` (a boolean), `validation`, `errormsg`, `description`, and `sharing` when it is `app` or `global`; not `sharing` `user`, `disabled`, the owner, the app or the name | the entry of `platforms/splunk.toml` for that tenant |

- **Format-preserving.** Comments, key order, quoting and indentation are kept. Only the changed values are rewritten, and the rest of each file stays byte for byte.
- **Object versions.** A write-back to an object is an edit of it: `metadata.modified` becomes the day of the fix, and `metadata.version` rises by one step: an integer by 1, a semantic version in its patch part ([rule-1.1](objects/rule-1.1.md), [versioning](versioning.md)). A write-back to a configuration file changes no object.
- **Order.** A run that fixes in both directions applies the write-back first, and its deploys compile from the workspace as the write-back leaves it; the dry run plans them the same way, on the overlay of the validate gate. When the write-back is not applied, because the validate gate refuses it or any of its writes fails, no deploy of the run starts: each fix whose action is `deploy` or `delete` is `not_attempted` with a `reason_code` that says why, so the run's code stays the write-back's own (`drift_fix_invalid` or `drift_fix_failed`). When the gate refuses the write-back, each `write_back` fix that the write-back would have written is `not_attempted` too, with a `reason_code` such as `write_back_invalid`; the findings the gate's diagnostics blame say so in their `reason`. `not_attempted` wins over `not_expressible` for a partly expressible finding, and its `reason` still names the refused fields; its `files` lists what the write-back would have written. A dry run whose gate refuses the write-back marks them the same way, so no row says `planned` for what the run with `--yes` would not do.
- **Two findings, one field.** When two findings would write one field with different values, neither writes that field; both are `not_expressible` with a `reason_code` that says so, and each still writes its other fields, as a partly expressible finding does. This is not `result: conflict`, which is one object whose differences resolve to both directions.
- **Partly expressible.** A finding with some fields the repository can hold and some it cannot writes the fields it can hold and is `not_expressible`, so it stays unresolved. A failure to write is `failed`, which wins over `not_expressible`, with the failure's `reason_code`. With `--yes`, `files` lists only what was written.
- **Validated or nothing.** The whole write-back is applied to a copy of the workspace, and `opentide validate` must pass on it. The copy MUST be what `opentide validate` would read after the write, file for file, and nothing else: an overlay of what `validate` reads that answers the changed files with their new text satisfies this; a copy that loses a linked folder, reads a file `validate` would not read, or fails on a file `validate` never reads does not. If it fails, nothing is written (`drift_fix_invalid`), and the report names the finding that broke it.
- **Not expressible.** A held value the repository cannot hold, or cannot be written because another finding writes the same field differently, is reported with `not_expressible` and never written. Examples: a field opentide does not send, a value outside the block's schema, a Sentinel query compiled from parts, a Sysdig rule's expanded macros, a membership in a policy the tenant chose by type (the block sets no `policies`), a platform's own disable (`autoDisabled`, which MUST NOT become `enabled: false`), whether a rule is enabled on the tenant (it follows the rule's status, and choosing a status is a person's decision; the block's `enabled` means whether opentide deploys the rule at all), and a change to one tenant of an entry shared by several.
- **In CI**, the write-back is pushed to a branch and opened as a pull request. It is never committed to the default branch.

#### Missing, lingering and unmanaged objects

| State | Toward the tenant | Toward the repository |
|-------|-------------------|-----------------------|
| `drifted` | deploy the object | write back its differing fields |
| `missing` | deploy creates it (under `DISABLEMENT`, only on a platform whose disable creates; elsewhere absent is `in_sync`) | only with `--delete`, and only when deployment state records the object, proving opentide deployed it: the object's block for that tenant is removed, and the rest of the object stays. Without the flag, reported |
| `lingering` | deploy deletes it, as its status asks | reported: keeping it means choosing a status, which is a person's decision |
| `not_deployed` | reported: the cause may be lost deployment state, and a create would leave a second copy on the tenant | reported |
| unmanaged (not in 1.0) | deleted only with `--delete` and opentide's ownership marker on the object | imported only with the ownership marker or an explicit `--select`, as a new object. Never in bulk |

A deletion the repository has not asked for always needs `--delete`: removing a block toward the repository, or deleting an unmanaged object (not in 1.0, with an ownership marker). Import always needs a marker or a selection. A state 1.0 only reports has `result: reported`.

### Fixtures

Read-back conformance fixtures live in this repository under `fixtures/drift/<platform>/`, for each platform with a read-back; an implementation copies them into its own tests:

| Path | Holds |
|------|-------|
| `compiled.json` | The expected body: what the platform's dry run compiles. A case that needs another one (a placeholder, a disabled rule) has `compiled/<name>.json`, and `cases.json` maps it: `{"<case>": {"compiled": "<name>"}}`. Every other case uses `compiled.json`. |
| `held/<case>.json` | A held body, one per difference class of [Profiles](#profiles). |
| `expected/<case>.json` | `{"state": "<state>", "differences": [...]}` for the case: `state` is one of the [States](#states) values, each difference `{path, kind, expected, observed}`. `differences` is non-empty exactly when `state` is `drifted`: a `missing`, `lingering`, `unreadable` or `in_sync` case lists none. |

Three Sysdig layouts differ from the table. The `sysdig` rule fixtures hold `{"rule", "policies", "recorded"}` in `held/<case>.json` (the rule's `GET`, or `null` for a `404` naming it; the policies' `ruleNames`; the policy ids deployment state records). `sysdig_falco_definition` and `sysdig_policy_name` hold the entry's or the policy's answer, or `null` for a `404` naming it, and each `expected/<case>.json` is the single-object form above. `sysdig_policy_membership` has one finding per policy desired or recorded, so its `expected/<case>.json` is an array of `{key, state, differences, notes}` with `key` `{rule, policy_id}`, each element following the rule above, and `notes` the finding's note codes (an information note for a policy a person added is `sysdig_policy_unrecorded`, never a finding of its own); its `held/<case>.json` is `{"policies": [...]}`. `splunk_search_macro` holds the stanza's answer, Splunk's entry envelope with `content` and `acl`, or `null` for a `404` naming the stanza, and each `expected/<case>.json` is the single-object form. In every directory a `cases.json` entry may also carry `input` (members overlaid on `compiled.json`), `disabled`, `scope` (Google SecOps: the tenant's data access scope, which no body carries) or `expect: "absent"`, as that platform's README states.

`fixtures/drift/policy/valid/*.toml` and `fixtures/drift/policy/invalid/*.toml` hold policy files. Each invalid file states the code it raises in a comment on its first line, `# expect: drift_policy_invalid`. The synthetic fixtures are copied from opentide, and each directory's README names the commit. Reverse fixtures, for each field with a reverse mapping, are `fixtures/drift/<platform>/reverse/<case>.json`, one of:

- `{"field", "held", "text"}`: `text` (a string or an integer) is what the reverse mapping writes for `held`, and compiling it yields a value equal to `held` under the field's comparison (its normalisation, such as case, or a whole number written as text);
- `{"field", "held", "refused"}`: `held` is not expressible in `field`, and nothing is written. `refused` is the `reason_code` opentide gives (for example `forward_normalises`, `outside_schema`); another implementation's code may differ, and the conformance check is that nothing is written.

`held` is what the platform's read-back holds, so a setting the platform answers as text is text (`"5"`); a case may also hold an equivalent form the reverse mapping accepts, which its platform's README names. `field` is the reverse mapping's field id, a non-empty string. Two optional members: `index`, the array indexes in the held path, in order (`queries[1]` is `index: [1]`), which choose the block's array entry and the compiled entry to compare; and `variant`, which names the rule shape the case is written into when one field has several, such as a value the platform block sets itself instead of the rule's shared one. Each platform's README lists its variants on a line that starts `Variants:`. `scripts/test_rfc_0024.py` checks the policy fixtures and the structure of the read-back and reverse fixtures (that an equivalent `held` form is named in the README is left to review); the platform's own test checks that each held body yields exactly its expected differences.

### Diagnostics

| Code | Where | Meaning |
|------|-------|---------|
| `drift_found` | `opentide drift` | At least one object is drift. Exit 1. |
| `drift_incomplete` | `opentide drift`, `opentide drift fix` | No drift, but some objects were not read. Exit 1. |
| `drift_policy_invalid` | both | The drift policy does not read, or is ambiguous. Exit 2. |
| `drift_unresolved` | `opentide drift fix` | A finding has no direction, or holds a value the repository cannot express or could not write, or its fix did not start. Exit 1. |
| `drift_fix_failed` | `opentide drift fix` | A deploy or a write-back failed. Exit 1. |
| `drift_fix_invalid` | `opentide drift fix` | The write-back would fail `opentide validate`; nothing is written and no deploy starts. Exit 1. |
| `planned` | `opentide drift fix` | A dry run's `status`. Exit 0. |
| `stale_inflight` | finding note | A shard older than `inflight_max_age`. |
| `no_field_identified` | finding note | The check rejects the rule, and no profile field differs. |
| `ci_cannot_create` | finding note | A `not_deployed` rule on a tenant no CI run can create on. |
| `sysdig_policy_unrecorded` | finding note | A membership a person added by hand. |
| `harfanglab_rule_leftover` | finding note | A HarfangLab YARA rule whose uuid also names a live Sigma rule of the tenant's Sigma source: a change of kind left it ([harfanglab-1.0](platforms/harfanglab-1.0.md#a-rule-of-the-other-kind-left-on-the-tenant)). |
| `exclusion_expired` | finding note | A rule that is `drifted` and whose record holds an [exclusion](exclusions.md#the-record) that no longer applies on this date: the tenant may still run it. The hygiene job, or a fix toward the tenant, removes it. |
| `conflict` | fix `result` | An object's differences resolve to both directions; nothing is fixed. |
| `not_attempted` | fix `result` | A fix that did not start: a deploy, because the write-back was not applied or the deploy would send another object the run did not settle; or a write-back the validate gate refused. |
| `not_expressible` | fix `result` | A held value the repository cannot hold, or a field two findings would write differently; makes the run `drift_unresolved`. |
| `excluded` | fix `result` | `--only` leaves the finding's direction out; it does not make the run `drift_unresolved`. |
| `output_not_written` | both | The report could not be written. Exit 2. |

## Relationships

- [RFC 0024](../rfcs/0024-drift-detection.md) — accepted proposal
- [deployment.md](deployment.md) — the deploy whose write the unchanged check models; narrowed deploys
- [deployment-state.md](deployment-state.md) — the bindings and the Sysdig Falco state file drift reads
- [workspace.md](workspace.md) — inflight shards, the `drift` CI job and `drift.toml`'s location
- [configuration.md](configuration.md) — the pipeline's drift options and `drift.toml`
- [platforms/index.md](platforms/index.md) — the `drift` capability column
- [platforms/sysdig-1.1.md](platforms/sysdig-1.1.md), [platforms/sysdig-falco-1.0.md](platforms/sysdig-falco-1.0.md) — the Sysdig kinds
- [objects/rule-1.0.md](objects/rule-1.0.md), [objects/rule-1.1.md](objects/rule-1.1.md) — what a write-back edits
- [validation.md](validation.md) — `opentide validate`, the gate of a write-back
- [exclusions.md](exclusions.md): what the expectation compiles in, and the record behind `exclusion_expired`

## Defaults & overrides

| Setting | Default | Override |
|---------|---------|----------|
| Direction | `report` | `drift.toml`'s `default` and `[[policy]]`; `drift fix --to` |
| `inflight_max_age` | 14 days | `drift.toml` |
| Strategy | every tenant in scope | `--strategy` |
| Write | none | `drift fix --yes` |
| Deletion | never | `drift fix --delete` |
| Report format | `text` | `--format markdown|json` |

## Examples

The drift policy of [The drift policy](#the-drift-policy) is [fixtures/drift/policy/valid/rfc-example.toml](../fixtures/drift/policy/valid/rfc-example.toml). A minimal one is [fixtures/drift/policy/valid/minimal.toml](../fixtures/drift/policy/valid/minimal.toml). The invalid policies are under [fixtures/drift/policy/invalid/](../fixtures/drift/policy/invalid/).

```text
opentide drift --strategy RELEASE --format markdown --output opentide-reports/drift.md
opentide drift fix --to tenant --platform sysdig          # what a fix would do; nothing is written
opentide drift fix --to tenant --platform sysdig --yes
```

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-13 | Initial normative spec from accepted [RFC 0024](../rfcs/0024-drift-detection.md): the definition and the verdict, profiles, the expectation, the states, inflight reconciliation, `opentide drift` with its exit codes and report, safety, the object kinds, directions and the drift policy (`drift.policy::1.0`), and `opentide drift fix`. |
| 1.1 | 2026-12-13 | `--allow-drift`'s exit 0 carries no `failure`, as the JSON envelope requires (`failure` exactly when the exit code is not 0); the code `drift_found` stays for exit 1. Found by the implementation review of opentide#3523. |
| 1.2 | 2026-12-13 | Paths: an empty key is written `\e` (only as a whole key), so it never prints as the root path; a malformed string is not a path. Found while implementing the path module of opentide#3523. |
| 1.3 | 2026-12-13 | The verdict no longer depends on the deploy reading first. 1.0 assumed every built-in deploy reads a rule before writing it; six do not (SentinelOne, CrowdStrike, Bitdefender, Graylog, Exabeam, HarfangLab), which left their rules `unsupported` although drift can read them. Drift is a point-in-time check independent of any deploy: in sync is now "the tenant holds what the repository defines", and the verdict is the platform's unchanged check, a pure function that a deploy skipping unchanged writes MUST also use ([The unchanged check](#the-unchanged-check)). From the independent review of 1.3: a field a merge-update cannot clear is still drift; a disable expects what the platform's disable leaves; Sysdig membership under `DISABLEMENT` is `recorded` ∪ `desired`; placeholders inside strings and send-time values; `enabled` is not a 1:1 write-back (example policy now `search`); `autoDisabled` at its own member; `401`/`403` and a route `404` are `not_reached`; `--allow-drift` and `--to report` never pass an incomplete run; a `passed` run says how many were not compared; `--only` lists the rest as `excluded`; `not_deployed` is not created by a fix, and is noted `ci_cannot_create` where CI cannot create; fixtures may use `compiled/<name>.json` with `cases.json`; a read-back is stated in its platform spec before `drift` is `yes`. A read-back may be a filtered or scanned list. HarfangLab reads YARA files by uuid. Deploy verification is out of scope (specifications#172). |
| 1.4 | 2026-12-13 | Read-backs stated in nine platform specs, implemented in opentide by #3608 to #3621 (some in review) ([platforms](platforms/index.md)), none qualified: no tenant answer has been recorded, so every fixture is synthetic and every `drift` capability stays `no`. Two requirements: a rule is `drifted` only with a difference listed and every listed difference makes it `drifted`, so the verdict and its explanation agree (on every parity fixture; at run time a rejection with no profile field stays `drifted` with no difference, noted `no_field_identified`); a `404` is `missing` only when the answer identifies the rule, any other is the route's and `not_reached`, and uncertain is never `in_sync`. The expectation of a deletion is what the platform's deletion leaves: Google SecOps `deletion = archive` expects the archived rule. Deploy defects: Splunk send-time cron fixed, a Splunk row (omitted typed settings restored in part, removed settings open), Elastic #3600 fixed, a Carbon Black Cloud row (rules sharing a report) open. The read endpoints table follows the platform specs. |
| 1.5 | 2026-12-13 | The read endpoints table links the Sentinel, Datadog and Bitdefender read-backs now stated in their platform specs, and notes each one. No requirement changes. |
| 1.6 | 2026-12-13 | The read-back conformance fixtures of [Fixtures](#fixtures) land in this repository for every platform with a read-back (`fixtures/drift/<platform>/`, plus the Sysdig kinds), synthetic and copied from opentide at a named commit. `expected/<case>.json` is `{state, differences}` instead of `{in_sync, differences}`, because 1.3 and 1.4 have states beyond in_sync and drifted; `differences` is non-empty exactly when `state` is `drifted`, matching 1.4's "drifted exactly when a difference is listed". The Sysdig layouts are described beside the table. |
| 1.7 | 2026-12-13 | From the implementation reviews of opentide#3669, #3670 and #3672. Neither `drift.policy::1.0` nor `drift fix` has shipped in a release, so the tightenings below change no file or report in use and need no new contract. Clarifications: `drift.toml` layers like any configuration file (the parent instance last and winning, arrays replace, a layer without `policy` keeps the earlier array; each layer's file passes every check on its own); faults name the file, line and column, and an overlap names both rules; a `fields` rule never matches a finding with no field and falls through to the rules without `fields`; no overflow on a large `inflight_max_age`; `--to` keeps `inflight_max_age` and still stops on an invalid policy; `--to report` gives `direction: null`, `action: report`, `result: reported`, and `--only` with it is a usage error; the write-back's validation reads exactly what `validate` would read after the write (an overlay qualifies). Tightenings: `platform` is a registry identifier, and a kind of one platform narrowed to another is invalid (1.6 accepted a rule that could never match); empty `platform`, `tenant` and `fields`, and the root path as a pattern (which would cover every path), are invalid; `opentide validate` checks `drift.toml` ([validation](validation.md#drift-policy) 1.30). JSON contract: `data.fixes` has one entry per `drifted`, `missing`, `lingering` or `not_deployed` finding, where 1.6 said one per finding; in sync, inflight and not compared have none. |
| 1.8 | 2026-12-13 | The nightly job runs one strategy: `setup ci` refuses `all`, which `opentide drift --strategy all` still takes ([configuration](configuration.md) 1.4, [workspace](workspace.md) 1.14). Clarified: `--strategy` takes `all`, and `--platform` repeats as the synopsis already showed (opentide accepted only one `--platform`). |
| 1.9 | 2026-12-13 | Fix rows gain `result: not_attempted`: a deploy starts only if every other object it sends is in sync, in flight, fixed toward the tenant or written back whole in the run, and no deploy starts when the write-back is not applied. Reverse fixtures may be `{field, held, refused}` (`refused` is opentide's `reason_code`), with optional `index` and `variant`; `text` is what the mapping writes and compiles back to a value equal to `held` under the field's comparison. Fix rows gain `reason_code` and `reason` for `not_expressible`, `reported`, `failed` and `not_attempted`. A partly expressible finding writes what it can and is `not_expressible`; a failed write is `failed`. Two findings writing one field differently are both `not_expressible`, not `conflict`. A run in both directions applies the write-back first and deploys from what it leaves. From the implementation reviews of opentide#3678 and the `drift fix --to repository` wiring plan. Neither `drift fix` nor its JSON has shipped in a release. |
| 1.10 | 2026-12-14 | A write-back the validate gate refuses leaves its `write_back` fixes `not_attempted` (not `planned`), the blamed findings naming the diagnostics in `reason`, in a dry run too. The objects a deploy sends are those its own plan sends to its tenant. `not_attempted` wins over `not_expressible`. From the review of the `drift fix --to repository` wiring (opentide#3700). |
| 1.11 | 2026-12-15 | Splunk's deploy defect of omitted settings is fixed; the members Splunk leaves to the tenant are its keys the compile never emits and the action parameters [splunk-1.0](platforms/splunk-1.0.md#drift-read-back) 1.4 names. |
| 1.12 | 2026-12-16 | Carbon Black Cloud's shared-report deploy defect is fixed: a rule is its own report, holding its IOC alone, and a foreign IOC in it is `drifted` ([carbon-black-cloud-1.0](platforms/carbon-black-cloud-1.0.md) 1.4, [RFC 0032](../rfcs/0032-carbon-black-one-rule-one-report.md)). |
| 1.13 | 2026-12-16 | The read endpoints table follows the tightened not-found signals: Sentinel's `404` says `not found` and names the rule id as `'<id>'` or `/<id>'` ([sentinel-1.0](platforms/sentinel-1.0.md#not-found) 1.5), Graylog's is `Event definition <id> doesn't exist` ([graylog-1.0](platforms/graylog-1.0.md#drift-read-back) 1.4). No requirement changes here (opentide#3849). |
| 1.14 | 2026-12-17 | The read endpoints table states CrowdStrike's read: the rule by `id` or `rule_id`, and a `200` whose only errors have `code` `404` is `missing` (platform-crowdstrike 1.4). |
| 1.15 | 2026-12-17 | The kind `splunk_search_macro` for `splunk` ([splunk-macros-1.0](platforms/splunk-macros-1.0.md#drift); [RFC 0033](../rfcs/0033-splunk-search-macros.md); opentidehq/opentide#3555): key `{app, name, arity}` as the macros state file keys it, read `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>`, in sync under the deploy's own unchanged check, both directions, the reverse mapping of its managed fields, fixtures in `fixtures/drift/splunk_search_macro/` (synthetic). `--kind` takes it. Splunk search macros leave the out-of-scope list, except those the repository does not hold (unmanaged). The kind is `splunk_search_macro`, not `macro`, which would read as Sysdig's Falco macro (`sysdig_falco_definition`'s `kind`). |
| 1.16 | 2026-12-21 | Pull-request staging: on a `PREVIEW`-only tenant drift reads bindings of the inflight id record after the shard, so a rule a pull request created there is compared, not `not_deployed`; `ci_cannot_create` remains only for a platform that does not adopt ([deployment-state](deployment-state.md#inflight-id-record) 1.21, [RFC 0041](../rfcs/0041-pull-request-staging.md), opentidehq/opentide#4228). |
| 1.17 | 2026-12-22 | HarfangLab's members are compared per kind and `content` without its final newlines ([harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back) 1.16, [RFC 0042](../rfcs/0042-harfanglab-sources-and-yara-ids.md)). A rule that does not compile is `unreadable` (`rule not compiled (<code>)`) instead of stopping the run ([opentide#4223](https://github.com/opentidehq/opentide/issues/4223)). |
| 1.18 | 2026-12-22 | A HarfangLab YARA file is read by its binding or found by its marker, never written; no candidate is `missing`, an incomplete or ambiguous lookup `unreadable` ([harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back) 1.18, [RFC 0042](../rfcs/0042-harfanglab-sources-and-yara-ids.md)). |
| 1.19 | 2026-12-22 | The finding note `harfanglab_rule_leftover`: a HarfangLab YARA rule whose uuid also names a live Sigma rule of the tenant's source ([opentidehq/opentide#4224](https://github.com/opentidehq/opentide/issues/4224), [harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back) 1.20). |
| 1.20 | 2026-12-22 | A rule to disable or delete with no binding is skipped, except on a platform whose spec defines a lookup without a binding: a HarfangLab YARA file is looked up by its marker, no candidate being `in_sync`, and a tenant with no YARA source is still skipped. With no binding, the remote id is the lookup's candidate when found, `null` otherwise ([harfanglab-1.0](platforms/harfanglab-1.0.md#drift-read-back)). |
| 1.21 | 2026-12-23 | Splunk: the read-back of a `platform::splunk::2.0` block ([splunk-2.0](platforms/splunk-2.0.md#drift-read-back), [RFC 0030](../rfcs/0030-splunk-2.0-saved-searches.md)). No parity fixtures yet. |
| 1.22 | 2026-12-23 | The expectation compiles the exclusions of the run's date; the finding note `exclusion_expired`; a difference in a field an exclusion compiles into is `not_expressible` toward the repository ([exclusions](exclusions.md) 1.0, [RFC 0025](../rfcs/0025-exclusions-on-every-platform.md)). |
| 1.23 | 2026-12-24 | Erratum, [the expectation](#the-expectation) ([opentidehq/opentide#4695](https://github.com/opentidehq/opentide/issues/4695)): on SentinelOne and CrowdStrike too, an absent rule expected disabled is in sync, since a disable creates nothing. Before, it was `missing`, and its fix recreated the rule. |
| 1.24 | 2026-12-24 | Erratum, [placeholders](#placeholders) ([opentidehq/opentide#4722](https://github.com/opentidehq/opentide/issues/4722)): the rule ids a Datadog query names are compiled from deployment state, not compared as `<rule:<uuid>>`, which reported every such rule as `drifted`. |
