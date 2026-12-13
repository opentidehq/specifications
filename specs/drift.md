---
spec: drift
version: "1.3"
schema_id: drift.policy::1.0
status: normative
supersedes: null
---

# Drift detection

## Summary

What opentide deploys drifts from the repository between deploys, and no push or pull request shows it. `opentide drift` reads each deployed object back from every tenant it deploys to and reports every difference. It only reads. `opentide drift fix` settles what it reports, in a direction chosen for each finding: toward the tenant (a narrowed `opentide deploy`) or toward the repository (an in-place edit of the fields opentide manages).

Drift is a check at a point in time, independent of any deploy: does each tenant still hold what the repository defines? One definition holds for every kind of object: an object is **in sync** on a tenant exactly when the tenant holds what the repository would deploy there, so that the next `opentide deploy` would change nothing. For a rule, the verdict is one function per platform, the platform's **unchanged check**, which compares the held object with the expected one under the platform's write semantics; a **profile** only explains it. A deploy that happens to read before it writes uses the same function, so the two never disagree, but drift never depends on a deploy reading, or running. Each object on each tenant gets one [state](#states), and an object that was not compared is never reported as in sync.

This spec is the normative text of accepted [RFC 0024](../rfcs/0024-drift-detection.md). The drift policy file, `.opentide/configurations/drift.toml`, has the contract `drift.policy::1.0`. The nightly CI job is specified in [workspace](workspace.md#drift-job) and its options in [configuration](configuration.md#drift-options).

## Requirements

Detection:

- An implementation MUST NOT create, update, enable, disable or delete anything on a tenant while detecting drift, and MUST NOT write to the workspace other than the report `--output` names. Only `opentide drift fix` writes, and only with `--yes`.
- A rule MUST be reported `in_sync` on a tenant only when its deploy, run now with the same strategy, would change nothing on that tenant for it: it would send nothing, or what it sends would leave the rule as the tenant holds it.
- For a platform with a drift read-back, the verdict MUST be that platform's [unchanged check](#the-unchanged-check), called on the expected and held bodies. A deploy that reads a rule before writing it MUST decide with the same function, never a second implementation of it. The profile's differences only explain the verdict: on every fixture they MUST be non-empty exactly when the unchanged check rejects.
- A platform's deploy not reading before it writes MUST NOT make its rules `unsupported`: a platform with a read-back and parity fixtures is compared.
- A rule that was not read, or whose platform has no read-back, MUST NOT be reported `in_sync`. It MUST be counted under its own state (`unreadable`, `not_reached` or `unsupported`).
- A tenant **accepts** a strategy when its platform configuration lists it in the tenant's `strategies`. A tenant that does not accept `PREVIEW` alone (it accepts `RELEASE`, or both) MUST be compared with committed objects alone: an inflight shard MUST NOT be applied to it.
- Dry-run placeholders (`<send-time:…>`, `<tenant-read:…>`, `<tenant:…>`) MUST NOT be compared as literal text.
- Each object kind MUST define in sync as "the next deploy would change nothing" for that kind, and MUST NOT be reported for a platform until its read and parity fixtures exist. Until then its objects are `unsupported`.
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

- `drift.toml` MUST contain only the keys of [The drift policy](#the-drift-policy). Two rules that [overlap](#the-drift-policy), a rule that sets a direction its kind does not support, an unknown key and an unreadable file are `drift_policy_invalid`. The check is static, on the file alone, and the run MUST stop before anything is compared.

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
| **Unchanged check** | A platform's pure function of an expected and a held body: true exactly when the write the deploy would send would leave the held object as it is ([The unchanged check](#the-unchanged-check)). |
| **Inflight shard** | `.opentide/inflight/<uuid>.json`, an open pull request's version of an object ([workspace](workspace.md#inflight-preview-shards)). |
| **Object kind** | A class of deployed object with its own definition of in sync, its read and its write-back ([Object kinds](#object-kinds)). |
| **Direction** | How a finding is resolved: `tenant` or `repository` ([Directions](#directions)). |
| **Drift policy** | `.opentide/configurations/drift.toml`: the direction per kind, platform, tenant or field. |
| **Write-back** | A fix toward the repository: an in-place edit of the fields opentide manages. |
| **Reverse mapping** | Per platform and field, how a held value becomes the repository's text: the inverse of what deploy compiles. |

### Scope

In 1.0:

- `opentide drift` over every object the repository deploys, or one kind, platform, strategy or tenant.
- The kinds `rule`, `sysdig_falco_definition`, `sysdig_policy_membership` and `sysdig_policy_name`. A platform is `unsupported` until its read-back and parity fixtures land.
- Inflight reconciliation on tenants that accept `PREVIEW`.
- Directions, the drift policy, and `opentide drift fix`: toward the tenant for every kind deploy can write; toward the repository for the fields with a 1:1 reverse mapping.

Out of 1.0, reserved for a later version:

- **Unmanaged objects**: objects on a tenant that the repository does not hold. Reporting them needs list endpoints and an ownership marker per platform. Import and delete of one are never done in bulk.
- **Other object kinds**: exception lists, notification channels, Carbon Black watchlists as a whole, and Splunk search macros until deploy writes them.
- **Write-back of fields without a 1:1 reverse mapping**, such as a compiled Sentinel query that a block builds from parts, or a Sysdig rule's expanded condition. They are reported as not expressible.
- **Plugin platforms.** A plugin's `inspect(remote_id)` is optional. A plugin without it is `unsupported`; one with it supplies its profile as data.
- **Compiling with the tenant's reads**, so that placeholder paths compare. In 1.0 a path holding a placeholder is not compared.

Not drift, and not reserved here: **deploy verification**, a deploy reading each rule back right after writing it to prove the write landed. That is a correctness check of the deploy, proposed separately ([specifications#172](https://github.com/opentidehq/specifications/issues/172)); drift is hygiene, at any point in time, whatever the cause of a difference. The two may share each platform's read-back and unchanged check.

### The comparison

A rule is in sync on a tenant exactly when the next deploy would change nothing there. Drift asks the platform's unchanged check:

```text
expected = dry_run(rule, tenant)                 # the body deploy would send
held     = read_back(platform, tenant, remote_id)
in_sync  = unchanged(platform, expected, held)   # the platform's unchanged check
diff     = explain(expected, held, profile)      # only when not in_sync
```

- **The verdict.** `in_sync` is the platform's unchanged check. A rule the check accepts is `in_sync` whatever the profile would list, and its differences are not reported. A rule the check rejects is `drifted`.
- **Placeholders first.** Before the check, at every path whose expected value is a [placeholder](#placeholders), the held body's value at that path is copied into the expected body (or the path removed when the tenant holds none). A placeholder therefore never makes the check reject, and is never compared as text.
- **A deploy defect hides drift.** Where the unchanged check ignores a field (a [deploy defect](#deploy-defects)), drift cannot see a change to it either: the verdict is the check. This is why the platform's `drift` capability stays `no` until the defect is fixed.
- **The explanation.** For a rule the check rejects, the profile lists the fields that differ. The state is `drifted` even if the profile finds no field: the finding then carries the note `no_field_identified`, saying that the next deploy would rewrite the rule and that no differing field was identified.
- **Parity.** Each platform with a read-back has a fixture per difference class of [Profiles](#profiles), and a test that, on each, the explanation is non-empty exactly when the check rejects. A change to the deploy's check cannot make drift's verdict wrong, because the verdict is the check. It can only leave a difference unexplained, which the parity fixtures catch.

A raw diff of the request and the response is not drift. A Sentinel deploy sends `queryFrequency: "PT01H00M00S"`; ARM returns `PT1H`, plus an `etag`, `triggerThreshold: 0` and `lastModifiedUtc`. After one portal edit of `enabled`, a raw diff reports six differences and one is drift.

#### The unchanged check

Each platform with a read-back has one unchanged check, a pure function `unchanged(expected, held)`, beside its deploy:

- **It models the deploy's write.** It is true exactly when the write the deploy would send would leave the held object as it is: for an update that replaces the object, every member the deploy can write equals the held one, and a writable member the tenant holds that the body omits is a difference; for an update that sets only the members it sends, every sent member equals the held one. Members the platform writes itself (ids, timestamps, counters) are ignored, and named.
- **One function.** A deploy that reads a rule before writing it MUST skip the write exactly when this function accepts, so drift and deploy never disagree. A deploy that writes without reading (SentinelOne, Bitdefender, and others whose update goes by the stored id) still has the function, which drift calls; a deploy is not made to read for drift's sake.
- **Uncertain is changed.** Where a member's read form is unknown or differs from what the deploy writes, the check rejects. A false `in_sync` hides drift; a false rejection only rewrites the rule on the next deploy.
- **Held by fixtures.** The parity fixtures below test the function, whichever side calls it.

#### Profiles

A profile is data, declared beside the platform's deploy. It explains a verdict and never decides one:

| Field | Difference it absorbs | Example |
|-------|-----------------------|---------|
| `owned` | Only these top-level keys are compared; the rest belong to the tenant. An owned key the repository does not send must hold its default. | Datadog `filters` and `thirdPartyCases` are the tenant's |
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
- A pattern **covers** a path when it matches the path or one of its prefixes. A profile's `server` and `secrets` patterns and a policy's `fields` apply to every path they cover: `fields = ["queries"]` takes `queries[0].query`, and nothing under a `secrets` path is printed. `default`, `durations` and `sets` apply to the path they match.

#### Placeholders

A dry run cannot know some values without a tenant: `<send-time:…>` (computed when the request is sent), `<tenant-read:…>` (read from the tenant first, such as Graylog notification ids resolved from aliases) and `<tenant:…>` (tenant settings). A path holding a placeholder is not compared in 1.0: the held value stands in for it before the check ([The comparison](#the-comparison)).

### The expectation

- **Which rules.** Drift runs the dry run of `opentide deploy --all --strategy PREVIEW --strategy RELEASE`, with deprecated rules kept. Each change it lists is one expectation: platform, tenant, uuid, status and action.
- **Present or absent.** An action that deploys or disables expects the rule present, with `enabled` as the action says. An action that deletes (status strategy `DELETION`) expects it absent.
- **Remote id.** On platforms whose tenants assign ids, the binding from [deployment state](deployment-state.md). Elsewhere, the id opentide derives.
- **No binding.** A rule to deploy whose platform assigns ids and which has no binding on the tenant is `not_deployed`; nothing is read. A rule to disable or delete with no binding is skipped: there is nothing to find.
- **Other kinds.** The same dry run gives the other kinds' expectations: the Falco entries it would write per tenant, the policies it would join, and the policy labels of `sysdig.toml`. Their remote ids come from the state file and the binding.
- **Scope.** `--strategy` limits the expectations to the tenants that accept that strategy, as `deploy` does. `--platform`, `--tenant` and `--kind` narrow further.

### States

| State | Meaning | Drift |
|-------|---------|:-----:|
| `in_sync` | The next deploy would change nothing. | no |
| `inflight` | On a tenant that accepts only `PREVIEW`, the held body matches an inflight shard's version and not the committed one ([Inflight](#inflight)). | no |
| `drifted` | Present, and the platform's unchanged check rejects what it holds (`enabled` included). | yes |
| `missing` | Expected present, absent on the tenant. | yes |
| `lingering` | Expected absent (`DELETION`), still present. | yes |
| `not_deployed` | No binding on a platform that assigns ids: never deployed, or its state was lost. | yes |
| `unreadable` | The tenant answered but refused the read, or sent a body that could not be parsed. | not compared |
| `not_reached` | A credential is unset or the tenant did not answer. | not compared |
| `unsupported` | The platform has no read-back, or the kind has no parity fixtures yet. | not compared |

`drifted` carries its differences. `unreadable` and `not_reached` carry the `reason`, with secrets redacted. A platform that deploys a rule disabled by its own action expects `enabled` as the action says. A tenant's own disable (Defender and Exabeam `autoDisabled`) is `drifted` on `enabled`, and its value is not expressible in a write-back ([Toward the repository](#toward-the-repository)).

### Inflight

The staging job deploys each pull request with `--strategy PREVIEW`, and `inflight_shards` then commits that pull request's objects to `.opentide/inflight/` on the default branch. A tenant that accepts only `PREVIEW` therefore holds the last pull request's version of a rule, which is not the committed object and is not drift.

- **Two expectations on PREVIEW tenants.** For a rule with an inflight shard, drift compiles the rule twice: from the committed object, and from the shard's object, applied with the overlay rule of [workspace](workspace.md#inflight-preview-shards) (a higher `metadata.version`, or an equal one in a wrapped shard). A held body *matches* an expectation when the platform's unchanged check accepts it against that expectation. One that matches the committed expectation is `in_sync`, whether or not it also matches the shard's. One that matches only the shard's is `inflight`: its `differences` are those against the committed expectation, and the finding names the shard's `change.number`, `change.url` and `written_at`.
- **Matching neither is drift.** The finding is `drifted`, with its differences against the committed expectation, and the shard's differences beside them, so an edit made on top of a preview is visible.
- **New rules from a pull request.** A rule that exists only in a shard is expected on PREVIEW tenants and is reported `inflight` when held. On platforms that assign ids, a CI PREVIEW deploy never creates a rule without a binding ([deployment state](deployment-state.md#deploy-decisions), row 6), so those rules do not occur there.
- **RELEASE tenants never take a shard.** A pull request's version found on a tenant that accepts only `RELEASE` is `drifted`.
- **Tenants that accept both strategies take no shard** (both listed in `strategies`, or the rule's status strategy is `UNIVERSAL`). They are production tenants for the rule. This is the conservative position: a team that deploys pull requests to its only tenant sees that version as drift.
- **Stale shards.** A shard whose pull request closed without merging stays until `generate inflight prune` removes it, and would hide drift for ever. A shard older than `inflight_max_age`, by `written_at`, is reported as the note `stale_inflight` beside the finding, and its rule is compared with the committed object alone. `inflight_max_age` is a whole number of days, default 14, a top-level key of `drift.toml`.

### The command

```text
opentide drift [--strategy PREVIEW|RELEASE]… [--platform P]… [--tenant T]… [--kind K]…
               [--format text|markdown|json] [--output FILE] [--allow-drift]
```

- `--kind` limits the comparison to object kinds: `rule`, `sysdig_falco_definition`, `sysdig_policy_membership`, `sysdig_policy_name`. The default is every kind the platforms in scope register.
- `--format markdown` and `--format json` print the report as the whole of stdout, or write it to `--output`.
- A pipeline's `all` scope ([configuration](configuration.md#drift-options)) is `--strategy PREVIEW --strategy RELEASE`; with no `--strategy`, every tenant in scope is compared.
- `--output` with `--json` keeps the command's envelope on stdout and writes the report to the file. This is the form CI uses.
- `--allow-drift` reports drift but exits 0, with status `issues` and `failure` null (the envelope carries `failure` exactly when the exit code is not 0), when every expectation was compared. A run with any `unreadable` or `not_reached` object still exits 1, with `drift_incomplete`, even when it also found drift: a run that could not read a tenant is never a pass.

#### Exit codes

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every compared object is `in_sync` or `inflight`. |
| 0 | `skipped` | | Nothing could be compared: every expectation is `unsupported`. |
| 1 | `issues` | `drift_found` | At least one object is `drifted`, `missing`, `lingering` or `not_deployed`. With `--allow-drift`: exit 0, status `issues`, no `failure`. |
| 1 | `failed` | `drift_incomplete` | No drift, but some objects are `unreadable` or `not_reached`. |
| 2 | `failed` | `drift_policy_invalid` | `drift.toml` does not read, holds a key or value this spec does not define, or two of its rules match one field at the same specificity. |
| 2 | `failed` | `usage_*` | A usage error. |
| 2 | `failed` | the cause's own code | Any other failure that kept the comparison from running or its report from being written: the configuration does not load, the dry run fails, `output_not_written`. |

Without `--allow-drift`, `drift_found` takes precedence over `drift_incomplete` (both exit 1). With it, `drift_incomplete` takes precedence. A run whose expectations are all `unsupported`, or that has none, is `skipped`, never `passed`.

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
| `notes` | Codes that qualify the finding: `stale_inflight`, `no_field_identified`, `sysdig_policy_unrecorded` (information, [Object kinds](#object-kinds)). |
| `reason` | For `unreadable` and `not_reached`: the error's class and HTTP status with a fixed message (`refused (HTTP 403)`). Otherwise `null`. |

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
2. a title, such as "2 objects out of step", "3 objects could not be read" or "tenants in sync";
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
- MUST give a `reason` as the error's class and HTTP status with a fixed message, never the vendor's response text or the request URL, which carry subscription, workspace, project and principal ids;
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
| `sentinel` | ARM `GET …/alertRules/{uuid}` | none: the uuid is the resource name | Durations in seconds; ARM defaults; ordered lists |
| `microsoft_defender` | Graph beta `GET /security/rules/detectionRules/{id}` | `opentide-` id prefix | `status: autoDisabled` is `drifted` on `enabled`; tactics as sets |
| `splunk` | `GET saved/searches/<name>` (Atom) | description line `opentide rule <uuid>` | Booleans as `1`/`true`; the deploy's check must compare `disabled` even when not sent ([deploy defects](#deploy-defects)) |
| `sentinel_one` | `GET /web/api/v2.1/cloud-detection/rules?ids=` | none | A list filtered to one id: an empty `data` is `missing`; ids near 1.9e18: never parse as floats |
| `crowdstrike` | `GET /correlation-rules/entities/rules/v1?ids=` | `comment` prefix | |
| `harfanglab` | `SigmaRule/{uuid}/`, `YaraFile/{uuid}/` | none | Both kinds by uuid ([harfanglab-1.0](platforms/harfanglab-1.0.md) 1.7) |
| `carbon_black_cloud` | watchlist, report, IOC | report title | N+1 reads, cached per run; IOC order is not drift |
| `elastic` | `GET /api/detection_engine/rules?rule_id=` | tags | Per space; `revision` and `updated_by` as evidence |
| `sysdig` | rule and policies | none | Disabled means held by no policy deployment state records for it |
| `bitdefender` | `getCustomRulesList` with `type: 1`, paged, scanned for the bound id | `opentide:<uuid>` tag | `type` defaults to exclusions; one listing per tenant per run, never per rule |
| `graylog` | `GET /api/events/definitions/{id}` | `opentide.<uuid>` tag (7.2+) | Notification aliases need a tenant compile |
| `exabeam` | `GET /correlation-rules/v2/rules/{id}` | description line | `autoDisabled`; 100 requests a minute |
| `google_secops` | rule and its `RuleDeployment` | none | Compare the latest revision only, never `revisionId` |
| `datadog` | `GET /api/v2/security_monitoring/rules/{id}` | `opentide_uuid:` tag | Owned keys only; tags as a set |

#### Deploy defects

A deploy defect is a field the deploy never repairs: its write leaves the field as the tenant holds it, or its unchanged check ignores it. Drift cannot report one either, since its verdict is the same check, so each is listed here and keeps the platform's `drift` capability `no` until it is fixed. They are implementation issues, not spec changes:

| Platform | Defect |
|----------|--------|
| `splunk` | Fixed ([opentide#3579](https://github.com/opentidehq/opentide/pull/3579)): `SavedSearch::unchanged` treats a search disabled by hand as a change, and the update sends `disabled = false`. |
| `microsoft_defender` | Fixed ([opentide#3581](https://github.com/opentidehq/opentide/pull/3581)): an update sends `recommendedActions: ""` when the block sets no recommendation. |
| `crowdstrike` | Fixed ([opentide#3578](https://github.com/opentidehq/opentide/pull/3578)): an update sends removed tactics and techniques as `""`; PATCH drops nulls, so they stayed. Open: removed `start`/`end` stay, because PATCH drops nulls ([opentide#3580](https://github.com/opentidehq/opentide/issues/3580)). |
| `sentinel` | Fixed (opentide `0932dac`, 2026-12-11): the unchanged check rejects held members the body no longer sends, and ARM's PUT is a create-or-replace. Fields the repository no longer sent were kept. |
| `elastic` | Fixed ([opentide#3582](https://github.com/opentidehq/opentide/pull/3582)): with an `actions` or `exceptions` table, a field it no longer sends is not copied back, so the `PUT` drops it and the check sees the difference. |
| `harfanglab` | Fixed ([opentide#3583](https://github.com/opentidehq/opentide/pull/3583)): a YARA file is created with the uuid as its `id` and put and deleted at `YaraFile/<uuid>/`. |

A platform's `drift` capability is `yes` only once its read-back and parity fixtures have landed and the defects on its row are fixed ([platforms](platforms/index.md#platform-capability-matrix)).

### Object kinds

#### What a kind defines

Rules are one kind of deployed object. A platform registers each kind it deploys, with:

| Part | What it is |
|------|------------|
| **Key** | How one object of the kind is named on a tenant, and how the repository names it. |
| **Expected** | What the next deploy would send for it, from the dry run. |
| **Held** | Its read from the tenant, by the remote id deployment state records. |
| **In sync** | When the next deploy would change nothing: the kind's unchanged check, the one the deploy calls where it reads first, with parity fixtures. |
| **Directions** | Which of `tenant` and `repository` the kind supports. |
| **Reverse mapping** | For each field, the repository text a held value writes back to, or "not expressible". |

The states apply to every kind. `missing`, `lingering` and `not_deployed` mean the same for an entry or a membership as for a rule.

#### The starting kinds

| Kind | Platform | Key | In sync when | Read | Directions |
|------|----------|-----|--------------|------|------------|
| `rule` | every platform with a read-back | the rule's uuid | the platform's unchanged check, explained by its profile | the platform's read endpoint | both |
| `sysdig_falco_definition` | `sysdig` | `{kind, name, append}` on a tenant, as the state file `.opentide/states/sysdig-falco/<tenant>.json` keys it | the entry's own condition (trailing white space ignored) or items (in order) equal those the enabled entry of `platforms/sysdig.toml` for that tenant would send ([sysdig-falco-1.0](platforms/sysdig-falco-1.0.md#lifecycle)) | `GET /api/secure/falco/macros/{id}` (lists likewise) | both |
| `sysdig_policy_membership` | `sysdig` | a rule's uuid and a policy id, on a tenant | reconcile would join and leave nothing: each desired policy holds the rule, and no policy that deployment state records for it, and that is no longer desired, still holds it. For a `DISABLEMENT` nothing is desired, so no recorded policy holds it ([sysdig-1.1](platforms/sysdig-1.1.md#reconcile)) | `GET /api/v2/policies/{id}`, its `ruleNames` | both |
| `sysdig_policy_name` | `sysdig` | a policy id of `tenants.setup.policies` | the policy's name on the tenant equals the `name` label in `sysdig.toml` (`sysdig_policy_renamed`) | `GET /api/v2/policies/{id}` | `repository` only: opentide never renames a policy |

- **Falco definitions are per tenant.** One entry of `platforms/sysdig.toml` may name several tenants. Its finding is per tenant, and a write-back that would change the entry for one tenant only is not expressible: 1.0 has no split of an entry.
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
kind = "rule"                      # … except a Splunk search disabled by hand in production
platform = "splunk"
tenant = "splunk-prod"
fields = ["disabled"]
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
| `policy.platform` | string | no | A platform identifier. Narrows the rule. |
| `policy.tenant` | string | no | A tenant name. Narrows the rule. |
| `policy.fields` | array of strings | no | Path patterns ([Paths](#paths)). Narrows the rule. Not for a rule whose findings carry no field (`missing`, `lingering`, `not_deployed`). |
| `policy.direction` | string | yes | `report`, `tenant` or `repository`. |

- **Matching.** Each difference takes the direction of the most specific rule that matches it. Specificity is, highest first: `fields`, then `tenant`, then `platform`, then `kind` alone, then `default`. A rule's specificity is that of the highest of the narrowing keys it sets. This order, fields over tenant over platform over kind, is the 1.0 position.
- **Overlap.** Two rules overlap when they have the same specificity and could match one difference: the same `kind`; for each of `platform` and `tenant`, unset in either rule or equal in both; and, at the `fields` level, a pattern of one and a pattern of the other that both cover some path (one is segment by segment compatible with a prefix of the other, where a key is compatible with an equal key or `*`, and an index with `[]`; `items[]` overlaps `items[0]`, `a.*` overlaps `a.b`, `queries` overlaps `queries[0].query`). Overlapping rules are `drift_policy_invalid`, decided on the file alone before anything is compared.
- **Kinds that support one direction.** A rule that sets `tenant` for `sysdig_policy_name` is `drift_policy_invalid`. A `default` that a kind does not support is not an error: that kind's findings have no direction.
- **Unknown keys and bad values.** An unknown key, a `direction` or `default` that is not `report`, `tenant` or `repository`, a missing `kind`, and an unreadable file are `drift_policy_invalid`.
- **The run wins.** `drift fix --to tenant|repository` sets the direction for the whole run and ignores the policy. `--to report` lists without fixing. A `--to` a kind does not support leaves its findings unresolved (`drift_unresolved`).
- **Missing, lingering and not deployed** take the direction of the object's kind, platform and tenant. No field applies to them.
- **One direction per object.** An object is fixed in the direction its differences resolve to, ignoring those that resolve to `report`, which stay reported. When its differences resolve to both `tenant` and `repository`, nothing is fixed for that object (`result: conflict`). A drifted object with no difference identified (`no_field_identified`) takes the direction of its kind, platform and tenant; toward the repository it is `not_expressible`.
- **`report` is no direction.** A rule's `direction = "report"`, and `default = "report"`, give a difference the JSON `direction` `null`.

### Fix mode

```text
opentide drift fix [--to tenant|repository|report] [--strategy …]… [--platform P]… [--tenant T]… [--kind K]…
                   [--only tenant|repository] [--delete] [--yes] [--format text|markdown|json] [--output FILE]
```

`drift fix` runs the comparison of `opentide drift` first, then resolves each finding in its direction. `--only tenant|repository` resolves only the findings whose direction is that one, and lists the others with `result: reported`; the nightly job uses `--only repository`, so that it never deploys. `--select KEY` (import of an unmanaged object) is reserved for a later version and is a usage error in 1.0. It is a separate subcommand, not a flag on `drift`, so that `opentide drift` holds no writer. Without `--yes` it is a dry run: it prints, per finding, the direction and the action it would take, and writes nothing.

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every finding was resolved, or nothing drifted. |
| 0 | `planned` | | A dry run (no `--yes`) in which every finding has a planned action: the plan is printed, nothing is written. The dry run applies the write-back to a copy of the workspace and runs the validate gate, so it can end `drift_fix_invalid`. |
| 0 | `skipped` | | The comparison was `skipped`: nothing could be compared. |
| 0 | `passed` | | `--to report`: every finding is listed and none is fixed, as `opentide drift` would report them, but without drift's exit 1. |
| 1 | `issues` | `drift_unresolved` | Some findings had no direction, or held a value the repository cannot express. Everything else was resolved (or planned). |
| 1 | `failed` | `drift_fix_failed` | A deploy or a write-back failed. What landed is reported, and the rest is left as it was. |
| 1 | `failed` | `drift_fix_invalid` | The write-back would fail `opentide validate`. Nothing was written to the workspace. |
| 1 | `failed` | `drift_incomplete` | Some objects could not be read, so they were neither compared nor fixed. |
| 2 | `failed` | `usage_*`, `drift_policy_invalid` | A usage error, or a policy that does not read. |
| 2 | `failed` | the cause's own code | Any other failure that kept the comparison from running or the report from being written. |

When more than one applies, the first of `drift_fix_failed`, `drift_fix_invalid`, `drift_incomplete`, `drift_unresolved` wins.

The `--json` envelope's `data` holds the `summary`, `platforms` and `findings` of the comparison, and `data.fixes`, one entry per finding:

| Field | Meaning |
|-------|---------|
| `kind`, `key`, `platform`, `tenant`, `state` | The finding's own. A rule carries `uuid` as its key. |
| `direction` | `tenant`, `repository` or `null`. |
| `action` | One of `deploy`, `write_back`, `delete`, `import` or `report`. |
| `result` | One of `planned`, `applied`, `failed`, `not_expressible`, `no_direction` (no rule or `--to` gives it a direction), `conflict` (its differences resolve to both directions; nothing is fixed) or `reported` (the direction applies, but 1.0 only reports this state: see [Missing, lingering and unmanaged objects](#missing-lingering-and-unmanaged-objects)). `no_direction`, `conflict`, `not_expressible` and `reported` make the run `drift_unresolved`, except under `--to report`. |
| `files` | For a write-back: the files it changed, and the paths in each. |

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
- a membership, by the rule's uuid on that tenant. Reconcile joins and leaves what is missing.

Everything deploy does applies: preflight, the write check, the order of definitions around rules, `max_changed_rules`, and the refusal to create in a run that cannot keep its id. A narrowed deploy never deletes a definition, so a `lingering` definition is deleted only by a full run, which `drift fix` names and does not start itself. A `lingering` rule is deleted with no flag, since its status is already `DELETION`: the repository asked for it, and the deploy would delete it anyway. A `missing` or `not_deployed` object is created, under the same rules as any create. The flag or interface by which a narrowed deploy selects a definition is not part of this spec.

#### Toward the repository

A write-back edits the workspace so that the next deploy would send what the tenant holds:

- **Only managed fields.** It changes only fields that have a reverse mapping, the inverse of what deploy compiles, per platform and field. Each reverse mapping has fixtures: a held value, the text it writes, and a test that compiling that text yields the held value again. The 1:1 fields of 1.0:

  | Kind | Fields | Written to |
  |------|--------|------------|
  | `rule` | the query or condition, `enabled`, severity | the platform block of the rule's object (`configurations.<platform>`), or the rule's shared field where the platform compiles from it |
  | `sysdig_falco_definition` | a macro's condition, a list's items | the entry of `platforms/sysdig.toml` for that tenant |
  | `sysdig_policy_membership` | the policy ids the rule is in | the block's `policies`, when the block sets them |
  | `sysdig_policy_name` | the policy's name | the `name` label of its `[[tenants.setup.policies]]` table in `platforms/sysdig.toml` |

- **Format-preserving.** Comments, key order, quoting and indentation are kept. Only the changed values are rewritten, and the rest of each file stays byte for byte.
- **Object versions.** A write-back to an object is an edit of it: `metadata.modified` becomes the day of the fix, and `metadata.version` rises by one step: an integer by 1, a semantic version in its patch part ([rule-1.1](objects/rule-1.1.md), [versioning](versioning.md)). A write-back to a configuration file changes no object.
- **Validated or nothing.** The whole write-back is applied to a copy of the workspace, and `opentide validate` must pass on it. If it fails, nothing is written (`drift_fix_invalid`), and the report names the finding that broke it.
- **Not expressible.** A held value the repository cannot hold is reported with `not_expressible` and never written. Examples: a field opentide does not send, a value outside the block's schema, a Sentinel query compiled from parts, a Sysdig rule's expanded macros, a membership in a policy the tenant chose by type (the block sets no `policies`), a platform's own disable (`autoDisabled`, which MUST NOT become `enabled: false`), and a change to one tenant of an entry shared by several.
- **In CI**, the write-back is pushed to a branch and opened as a pull request. It is never committed to the default branch.

#### Missing, lingering and unmanaged objects

| State | Toward the tenant | Toward the repository |
|-------|-------------------|-----------------------|
| `drifted` | deploy the object | write back its differing fields |
| `missing` | deploy creates it | only with `--delete`, and only when deployment state records the object, proving opentide deployed it: the object's block for that tenant is removed, and the rest of the object stays. Without the flag, reported |
| `lingering` | deploy deletes it, as its status asks | reported: keeping it means choosing a status, which is a person's decision |
| `not_deployed` | deploy creates it | reported |
| unmanaged (not in 1.0) | deleted only with `--delete` and opentide's ownership marker on the object | imported only with the ownership marker or an explicit `--select`, as a new object. Never in bulk |

A deletion the repository has not asked for always needs `--delete`: removing a block toward the repository, or deleting an unmanaged object (not in 1.0, with an ownership marker). Import always needs a marker or a selection. A state 1.0 only reports has `result: reported`.

### Fixtures

Read-back conformance fixtures live under `fixtures/drift/<platform>/`, for each platform with a read-back:

| Path | Holds |
|------|-------|
| `compiled.json` | The expected body: what the platform's dry run compiles. |
| `held/<case>.json` | A held body, one per difference class of [Profiles](#profiles). |
| `expected/<case>.json` | `{"in_sync": bool, "differences": [...]}` for the case, each difference `{path, kind, expected, observed}`. `in_sync` is `true` exactly when `differences` is empty. |

`fixtures/drift/policy/valid/*.toml` and `fixtures/drift/policy/invalid/*.toml` hold policy files. Each invalid file states the code it raises in a comment on its first line, `# expect: drift_policy_invalid`. Reverse fixtures, for each field with a reverse mapping, are `fixtures/drift/<platform>/reverse/<case>.json`: `{"field", "held", "text"}`, where compiling `text` yields `held` again. `scripts/test_rfc_0024.py` checks the policy fixtures and the structure of the read-back fixtures; the platform's own test checks that each held body yields exactly its expected differences.

### Diagnostics

| Code | Where | Meaning |
|------|-------|---------|
| `drift_found` | `opentide drift` | At least one object is drift. Exit 1. |
| `drift_incomplete` | `opentide drift`, `opentide drift fix` | No drift, but some objects were not read. Exit 1. |
| `drift_policy_invalid` | both | The drift policy does not read, or is ambiguous. Exit 2. |
| `drift_unresolved` | `opentide drift fix` | A finding has no direction, or holds a value the repository cannot express. Exit 1. |
| `drift_fix_failed` | `opentide drift fix` | A deploy or a write-back failed. Exit 1. |
| `drift_fix_invalid` | `opentide drift fix` | The write-back would fail `opentide validate`. Exit 1. |
| `planned` | `opentide drift fix` | A dry run's `status`. Exit 0. |
| `stale_inflight` | finding note | A shard older than `inflight_max_age`. |
| `no_field_identified` | finding note | The check rejects the rule, and no profile field differs. |
| `sysdig_policy_unrecorded` | finding note | A membership a person added by hand. |
| `conflict` | fix `result` | An object's differences resolve to both directions; nothing is fixed. |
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
| 1.3 | 2026-12-13 | The verdict no longer depends on the deploy reading first. 1.0 assumed every built-in deploy reads a rule before writing it; eight do not (SentinelOne, CrowdStrike, Bitdefender, Graylog, Exabeam, Google SecOps, Carbon Black Cloud, HarfangLab at 1.0), which left their rules `unsupported` although drift reads them. In sync is now "the next deploy would change nothing"; the verdict is the platform's unchanged check, a pure function that models the deploy's write and that a deploy reading first MUST also use ([The unchanged check](#the-unchanged-check)). A read-back may be a filtered or scanned list. HarfangLab reads YARA files by uuid. The deploy-defects note no longer says drift reports a defect it cannot see. |
