# RFC 0024: Drift detection

- **RFC:** 0024
- **Title:** Drift detection: reconciling tenants with the repository
- **Author:** opentide maintainers
- **Status:** accepted
- **Accepted:** 2026-12-13 ([#166](https://github.com/opentidehq/specifications/pull/166))
- **Created:** 2026-12-09
- **Updated:** 2026-12-12: drift covers platform-level objects, not only rules (object kinds); each finding resolves toward the tenant or toward the repository; `opentide drift fix` applies the direction ([opentidehq/opentide#3555](https://github.com/opentidehq/opentide/issues/3555)). 2026-12-13: the verdict is the deploy's own unchanged check, called, and the profile only explains it; every failure that is not drift exits 2; reasons never carry vendor text; a skipped run never closes the issue (the review of opentidehq/opentide#3523). Superseded in part by [drift](../specs/drift.md) 1.3: the premise that every built-in deploy reads a rule before writing it was false, so the verdict is the platform's unchanged check, a function modelling the deploy's write, whether or not the deploy reads first. Superseded in part by drift 1.8, configuration 1.4 and workspace 1.14: the nightly job runs one strategy, and `all`, the `strategy` input and `OPENTIDE_DRIFT_STRATEGY` are gone from it. Superseded in part by drift 1.15 and [RFC 0033](0033-splunk-search-macros.md) (2026-12-17): the `splunk_search_macro` row of 12.2 is settled, keyed by `{app, name, arity}` on a tenant as `.opentide/states/splunk-macros/<tenant>.json` keys it (not the stanza name alone: one name may be defined with several argument counts and in several apps), read with `GET /servicesNS/nobody/<app>/configs/conf-macros/<stanza>`, in sync under the deploy's own unchanged check, both directions.
- **Issue:** [opentidehq/specifications#123](https://github.com/opentidehq/specifications/issues/123)
- **PR:** [#124](https://github.com/opentidehq/specifications/pull/124)
- **Related:** [RFC 0010](0010-deployment-external-ids.md) (deployment state: the vendor ids drift reads), [RFC 0023](0023-backtesting-and-alert-budgets.md) (backtesting: the other read-only tenant check, and the CI conventions this shares), the platform RFCs [0007](0007-elastic-security-platform.md), [0014](0014-sysdig-falco-platform.md) to [0019](0019-google-secops-yara-l.md), [0021](0021-defender-graph-beta-detection-rules.md) and [0022](0022-datadog-cloud-siem-platform.md) (the blocks drift compiles and reads back), [RFC 0028](0028-sysdig-live-tenant-corrections.md) and [RFC 0029](0029-falco-definitions.md) (Sysdig policy membership and Falco definitions, two of the object kinds)
- **Implementation:** a prototype on opentidehq/opentide branch `claude/charming-newton-j36p29`, the command, the JSON and Markdown reports, `setup ci --drift`, and read-backs for Sentinel, Elastic and Datadog.
- **Name:** decided: the feature is **drift** (`opentide drift`, `setup ci --drift`, `drift_found`, `drift_incomplete`). It is never called hygiene, the prototype's first name, which the repository owner replaced on 2026-12-11 ([#123](https://github.com/opentidehq/specifications/issues/123)).

This RFC is **accepted**. The specs it names in [Affected specs](#1-affected-specs) landed with it, with their fixtures, `SPECS.md` and `CHANGELOG.md`: [specs/drift.md](../specs/drift.md) and the minor bumps of the table below.

Research was done on 2026-12-09 against:

- the vendors' public API references for the read endpoint of each of the fourteen built-in platforms;
- opentide's connectors at the prototype's base: each deploy's read-before-write check (opentide#1711), which already decides when a rule is unchanged.

A fact the sources did not settle is marked **(unverified)**. Each is listed in [Unresolved questions](#unresolved-questions).

## Summary

What opentide deploys drifts from the repository between deploys, and no push or pull request shows it. Typical causes:

- a rule edited, disabled or deleted in a console;
- a `REMOVED` rule still running;
- a Falco macro or list edited in the Sysdig console, or a rule taken out of a Sysdig policy by hand;
- a deploy that failed part way.

**`opentide drift`** reads each object back from every tenant it deploys to and reports every difference. It only reads, never writes. **`opentide drift fix`** settles what it reports, in a direction chosen for each finding.

- **One definition per object kind.** An object is **in sync** on a tenant exactly when the next `opentide deploy` would send it nothing. Each kind of object writes down what that means for it:
  - rules: the deploy's own unchanged check, written down per platform as a **profile**;
  - Sysdig Falco macros and lists: the entry's condition or items ([sysdig-falco 1.0](../specs/platforms/sysdig-falco-1.0.md));
  - Sysdig policy membership: what reconcile would join or leave ([sysdig-1.1](../specs/platforms/sysdig-1.1.md#reconcile)), and the policy names of `sysdig.toml`;
  - Splunk search macros, once deploy writes them (opentide#3554).

  Drift and deploy therefore cannot disagree on whether an object changed. Further kinds are added by registering a kind for a platform.
- **Not a raw JSON diff.** What a deploy sends is not what the platform returns. The server writes its own fields, fills defaults, rewrites durations and sorts lists. The profile names each of those differences, so they are not reported as drift.
- **States.** Each object on each tenant gets one state:
  - `in_sync`;
  - `inflight`: a staging tenant holds an open pull request's last deploy;
  - drift: `drifted`, `missing`, `lingering`, `not_deployed`;
  - not compared: `unreadable`, `not_reached`, `unsupported`.

  An object that was not compared is never reported as in sync.
- **Inflight.** Tenants that accept `PREVIEW` hold what the last pull request deployed. Drift reads `.opentide/inflight/`, so that version is reconciled rather than reported as drift. Production tenants never take a shard.
- **Directions.** Each finding resolves one of two ways:
  - `tenant`: the repository is the truth, and the tenant is realigned;
  - `repository`: the tenant is the truth, and the workspace is updated to match.

  The direction is chosen per run (`--to`), or by a **drift policy**, `.opentide/configurations/drift.toml`, per object kind, platform, tenant or field. With neither, a finding is only reported.
- **Fix mode.** `opentide drift fix` is a dry run unless given `--yes`.
  - Toward the tenant, it runs a narrowed `opentide deploy` of exactly the drifted objects. Deploy stays the only writer to a tenant.
  - Toward the repository, it edits only the fields opentide manages, in place, keeping the file's layout. `opentide validate` must pass, or nothing is written. In CI it opens a pull request instead of committing.
- **Reports.** `--json` for machines, with the kind, both values and the direction that would apply. `--format markdown` writes a report ready to be an issue body.
- **CI.** `opentide setup ci --drift` adds a nightly job on the default branch, never on a push or a pull request. It is scoped by strategy, platform and tenant, waits for any deploy in progress, and keeps one issue open while a tenant is out of step.

```text
opentide drift --strategy RELEASE --format markdown --output opentide-reports/drift.md
opentide drift fix --to tenant --platform sysdig          # what a fix would do; nothing is written
opentide drift fix --to tenant --platform sysdig --yes
```

## Motivation

- **Consoles are writable.** Every platform lets an analyst edit, disable or delete a rule in its UI. Some tune a noisy rule at 3 a.m. Some platforms disable a rule themselves: Defender's `autoDisabled`, Exabeam's `autoDisabled`. The repository keeps saying the rule is live.
- **Deploys fail part way.** A deploy that times out after updating half the tenants leaves the rest on the old version. The production write-back keeps the ids it recorded, but nothing reports the rules it never reached.
- **Deletion is a promise.** A rule moved to `REMOVED` is deleted on the next `RELEASE` deploy of that rule. If that deploy failed, or the rule was re-created by hand, it runs on with no owner.
- **Lost state.** On platforms whose tenants assign rule ids, a lost deployment-state shard means the next deploy creates a duplicate. Today nothing tells the team before that deploy.
- **Audits.** Detection-as-code is only true if the code is what runs. An auditor's question, "is production what is in git?", has no answer today short of redeploying everything.

- **Rules are not the only objects.** A Sysdig rule runs only through a policy, and a hand-edited membership changes what runs without touching the rule. Falco macros and lists that rules name are deployed objects of their own ([RFC 0029](0029-falco-definitions.md)). Splunk search macros will be (opentide#3554). Comparing rules alone misses drift in all of them.

A redeploy is not the answer. It overwrites a console fix that may have been right, sends every rule, and hits `max_changed_rules`. Drift tells the team what differs, so a person decides whether to deploy, revert the console change, or take it into the repository. Once that is decided, the decision should not be a manual chore: `drift fix` carries it out in the chosen direction, through the same safety as a deploy, or as a reviewed change to the repository.

## Detailed design

### 1. Affected specs

This draft edits no spec. On acceptance, these land in one PR with their fixtures:

| Path | Change |
|------|--------|
| `specs/drift.md` (new, 1.0) | Everything below that is normative: the definition (4), the expectation (5), the states (6), inflight reconciliation (7), the report model and exit codes (8), read-only and redaction (9), the object kinds (12), directions and the drift policy (13), and fix mode with its report and exit codes (14). |
| `specs/platforms/index.md` | A `drift` column in the capability matrix: `yes` or `no` per platform (11), beside deploy and query validation. |
| `specs/workspace.md` | Inflight shards gain a second consumer: drift on tenants that accept `PREVIEW` (7). The CI jobs table gains `drift` (10). `.opentide/configurations/drift.toml` joins the configuration files (13). |
| `specs/deployment-state.md` | `opentide drift` is a read-only consumer of bindings and of the Sysdig Falco state files. It never writes either, and a missing binding is `not_deployed` (6). `drift fix` writes state only through the deploy it runs (14). |
| `specs/deployment.md` | A deploy narrowed to the objects a fix names, beside `--uuid` and `--file`: a Falco definition entry by its key, a rule's policy membership on one tenant (14.2). |
| `specs/platforms/sysdig-1.1.md`, `specs/platforms/sysdig-falco-1.0.md` | Each registers its object kinds: in sync, the read, and the reverse mapping of each field (12). |
| `specs/objects/rule-1.0.md`, `rule-1.1.md` | A write-back is an edit of the object: `metadata.modified` and `metadata.version` change as any edit's do (14.3). |
| `specs/configuration.md` | The `drift` options of the generated pipeline (10.2), and the drift policy, `drift.toml` (13). |
| `SPECS.md`, `CHANGELOG.md` | The new spec and the minor bumps above. |

- **Schema IDs.** No `metadata.schema` changes. No object, platform block or vocabulary changes: drift reads blocks as they are, and a write-back writes only what the blocks already hold. `drift.toml` gets a contract, `drift.policy::1.0`.
- **Fixtures.** `fixtures/drift/<platform>/` for each platform with a read-back. Each holds:
  - a compiled body;
  - a held body for every difference class of section 4.3;
  - the expected `differences`.

  `scripts/test_rfc_0024.py` checks that each held body yields exactly its expected differences.
- **Reverse fixtures.** For each field with a reverse mapping (14.3), a held value and the repository text it writes back, and a test that compiling that text yields the held value again.
- **Policy fixtures.** Valid and invalid `drift.toml` files, each invalid one with the code it raises.

The normative core that `specs/drift.md` states, in RFC 2119 terms:

- An implementation MUST NOT create, update, enable, disable or delete anything on a tenant while detecting drift.
- A rule MUST be reported `in_sync` on a tenant only when its deploy, run now with the same strategy, would send that tenant nothing for it.
- For a platform with a drift read-back, the verdict MUST be that platform's deploy unchanged check itself, called on the expected and held bodies, never a second implementation of it. The profile's differences only explain the verdict: on every fixture they MUST be non-empty exactly when the unchanged check says the deploy would write.
- A rule that was not read, or whose platform has no read-back, MUST NOT be reported `in_sync`. It MUST be counted under its own state.
- A tenant that accepts only `RELEASE` MUST be compared with committed objects alone. An inflight shard MUST NOT be applied to it.
- A report MUST NOT print a field that the platform's profile marks secret. Values MUST be cut at a fixed length. A `reason` MUST NOT carry the vendor's response text or the request's URL.
- A run that fails for any cause other than drift MUST exit 2, never with drift's exit code.
- Dry-run placeholders (send-time values, tenant reads) MUST NOT be compared as literal text.
- Each object kind MUST define in sync as "the next deploy would send it nothing" for that kind, and MUST NOT be reported for a platform until its read and parity fixtures exist.
- `opentide drift` MUST NOT write to a tenant or to the workspace. Only `opentide drift fix` writes, and only with `--yes`.
- A fix toward the tenant MUST write only through `opentide deploy`, narrowed to the objects it fixes.
- A fix toward the repository MUST change only fields that have a reverse mapping, MUST leave the rest of each file byte for byte, and MUST write nothing unless `opentide validate` passes on the result.
- A value the repository cannot express MUST be reported, never written.
- A fix MUST NOT delete an object, on either side, without an explicit flag. On the tenant side it also needs opentide's ownership marker on the object.

### 2. Terminology

| Term | Meaning |
|------|---------|
| **Expected body** | What a deploy would send for a rule to a tenant: the dry run's compiled body, after that tenant's modifiers. |
| **Held body** | What the tenant returns when the rule is read by its id. |
| **Remote id** | The id the rule has on the tenant: the binding in deployment state on platforms that assign ids, otherwise the id opentide derives (the uuid, `opentide-<uuid>`, the saved search name). |
| **Profile** | One platform's rules for comparing an expected and a held body (4.3). |
| **Difference** | One path whose values differ: `changed`, `missing` (sent but not held) or `added` (held but not sent), with both values. |
| **Read-back** | A platform's implementation of reading one rule by its remote id. |
| **Inflight shard** | `.opentide/inflight/<uuid>.json`, an open pull request's version of an object ([workspace](../specs/workspace.md#inflight-preview-shards)). |
| **Object kind** | A class of deployed object with its own definition of in sync, its read and its write-back: `rule`, `sysdig_falco_definition`, `sysdig_policy_membership`, `sysdig_policy_name` (12). |
| **Direction** | How a finding is resolved: `tenant` (realign the tenant with the repository) or `repository` (write the tenant's value into the workspace) (13). |
| **Drift policy** | `.opentide/configurations/drift.toml`: the direction per kind, platform, tenant or field (13). |
| **Write-back** | A fix toward the repository: an in-place edit of the fields opentide manages (14.3). |
| **Reverse mapping** | Per platform and field, how a held value becomes the repository's text: the inverse of what deploy compiles (14.3). |

### 3. Scope

**In 1.0:**

- `opentide drift` over every object the repository deploys, or one kind, platform, strategy or tenant.
- The object kinds of section 12:
  - `rule`, with read-backs for Sentinel, Elastic and Datadog and parity fixtures. The other built-in platforms are `unsupported` until their read-back lands (11).
  - Sysdig's `sysdig_falco_definition`, `sysdig_policy_membership` and `sysdig_policy_name`.
- Inflight reconciliation on tenants that accept `PREVIEW`.
- Directions and the drift policy (13), and `opentide drift fix` (14):
  - toward the tenant, for every kind deploy can write;
  - toward the repository, for the fields with a 1:1 reverse mapping: a rule's query or condition, `enabled` and severity; a Falco macro's condition and a list's items; a policy's name label.
- JSON and Markdown reports for both commands, and the nightly job in `opentide setup ci` (GitHub, GitLab, Azure). The job only reports. It never fixes, and at most opens a pull request when a policy says `repository` (10.1).

**Out of 1.0:**

- **Unmanaged objects**, on the tenant but not in the repository. Reporting them needs list endpoints and an ownership marker per platform (11). Importing one into the repository, or deleting it from the tenant, needs that marker or an explicit selection (14.4). That is a later version (unresolved question 3).
- **Other object kinds**: exception lists, notification channels, Carbon Black watchlists as a whole, and Splunk search macros until deploy writes them (opentide#3554). Each joins by registering a kind (12.3).
- **Write-back of fields without a 1:1 reverse mapping**, such as a compiled Sentinel query that a block builds from parts, or a Sysdig rule's expanded condition (14.3). They are reported as not expressible.
- **Plugin platforms.** A plugin may implement the read-back and the reverse mapping later (11.3).

### 4. The comparison

#### 4.1 One definition

A rule is in sync on a tenant exactly when the next deploy would send it nothing. That definition already exists in code: every built-in deploy reads a rule before writing it, and skips the write when the tenant holds what it would send. Drift calls that check; it does not restate it:

```text
expected = dry_run(rule, tenant)          # the body deploy would send
held     = read_back(platform, tenant, remote_id)
in_sync  = unchanged(platform, expected, held)   # the deploy's own check, the same function
diff     = explain(expected, held, profile(platform))   # only when not in_sync
```

- **The verdict.** `in_sync` is the deploy's unchanged check, the function the deploy calls before it writes. A rule the check accepts is `in_sync` whatever the profile would list, and its differences are not reported.
- **The explanation.** For a rule the check rejects, the profile (4.3) lists the fields that differ. The state is `drifted` even if the profile finds no field; the report then says that the next deploy would rewrite the rule and that no differing field was identified.
- **Parity.** Each platform with a read-back has a fixture per difference class (4.3), and a test that, on each, the explanation is non-empty exactly when the check rejects. A change to the deploy's check cannot make drift's verdict wrong, because the verdict is the check. It can only leave a difference unexplained, which the parity fixtures catch.

A first prototype compared with the profile alone, kept in step with each deploy by parity tests. Its review (opentidehq/opentide#3523) found the profile had already diverged from two deploys within days: false drift on every disabled Datadog rule, and false `in_sync` where a profile default accepted a member the deploy would replace.

#### 4.2 Why not a raw diff

The Sentinel body a deploy sends, and what ARM returns after an unchanged deploy and one edit in the portal:

```json
{"kind": "Scheduled", "properties": {"displayName": "Suspicious LSASS access", "enabled": true,
  "queryFrequency": "PT01H00M00S", "queryPeriod": "P1D", "severity": "High"}}
```

```json
{"id": "/subscriptions/…/alertRules/7f1c…", "etag": "\"3c00a1f2-0000…\"", "kind": "Scheduled",
 "properties": {"displayName": "Suspicious LSASS access", "enabled": false,
  "queryFrequency": "PT1H", "queryPeriod": "PT24H", "severity": "High",
  "triggerThreshold": 0, "lastModifiedUtc": "2026-12-08T21:14:03Z"}}
```

A raw diff reports six differences. One is drift: `properties.enabled`.

#### 4.3 Profiles

A profile is data, declared beside the platform's deploy. It explains a verdict and never decides one (4.1):

| Field | Difference it absorbs | Example |
|-------|-----------------------|---------|
| `owned` | Only these top-level keys are compared; the rest belong to the tenant. An owned key the repository does not send must hold its default. | Datadog `OWNED`: `filters` and `thirdPartyCases` are the tenant's |
| `server` | Paths the server writes, ignored. `[]` stands for any list index. | ARM `etag`, `systemData`, `properties.lastModifiedUtc`; Kibana `revision`, `updated_at`, `created_by` |
| `default` | A path missing from the expected body equals the platform's default. | Sentinel `triggerThreshold: 0`, `groupByEntities: []`; Kibana `max_signals: 100` |
| `durations` | Compared in seconds. | `PT01H00M00S` = `PT1H`; `P1D` = `PT24H`; Kibana `5m` = `300s` |
| `sets` | Compared as sets of canonical values. | Datadog `tags` |
| `trim_end` | Trailing whitespace ignored in strings. | A query saved from a console with a trailing newline |
| `report_added` | Whether a held field the repository does not send is drift. On for platforms whose deploy replaces the whole rule; off where the tenant owns the rest. | Off for Datadog |
| `secrets` | Paths never printed, compared by value only. | Splunk `action.*` credentials |

Numbers compare by value (`5` = `5.0`). Values the deploy copies from the tenant before writing, such as Kibana `exceptions_list` and `actions`, are copied the same way before comparing.

#### 4.4 Placeholders

A dry run cannot know some values without a tenant:

- `<send-time:…>`: computed when the request is sent;
- `<tenant-read:…>`: read from the tenant first, such as Graylog notification ids resolved from aliases;
- `<tenant:…>`: tenant settings.

In 1.0 a path holding a placeholder is not compared. In a later version, drift compiles with the tenant's reads so that those paths compare too (unresolved question 1).

### 5. The expectation

- **Which rules.** Drift runs the dry run of `opentide deploy --all --strategy PREVIEW --strategy RELEASE`, with deprecated rules kept. Each change it lists is one expectation: platform, tenant, uuid, status and action.
- **Present or absent.** An action that deploys or disables expects the rule `Present`, with `enabled` as the action says. An action that deletes (status strategy `DELETION`) expects it `Absent`.
- **Remote id.** On platforms whose tenants assign ids, the binding from [deployment state](../specs/deployment-state.md). Elsewhere, the id opentide derives.
- **No binding.** A rule to deploy whose platform assigns ids and which has no binding on the tenant is `not_deployed`; nothing is read. A rule to disable or delete with no binding is skipped: there is nothing to find.
- **Other kinds.** The same dry run gives the other kinds' expectations: the Falco entries it would write per tenant, the policies it would join, and the policy labels of `sysdig.toml`. Their remote ids come from the state file and the binding.
- **Scope.** `--strategy` limits the expectations to the tenants that accept that strategy, as `deploy` does. `--platform`, `--tenant` and `--kind` narrow further.

### 6. States

| State | Meaning | Drift |
|-------|---------|:-----:|
| `in_sync` | The next deploy would send nothing. | no |
| `inflight` | On a tenant that accepts `PREVIEW`, the held body matches an inflight shard's version (7). | no |
| `drifted` | Present, but a compared path differs, `enabled` included. | yes |
| `missing` | Expected present, absent on the tenant. | yes |
| `lingering` | Expected absent (`DELETION`), still present. | yes |
| `not_deployed` | No binding on a platform that assigns ids: never deployed, or its state was lost. | yes |
| `unreadable` | The tenant answered but refused the read, or sent a body that could not be parsed. | not compared |
| `not_reached` | A credential is unset or the tenant did not answer. | not compared |
| `unsupported` | The platform has no read-back. | not compared |

`drifted` carries its differences. `unreadable` and `not_reached` carry the reason, with secrets redacted.

### 7. Inflight

The staging job deploys each pull request with `--strategy PREVIEW`. `inflight_shards` then commits that pull request's objects to `.opentide/inflight/` on the default branch. A tenant that accepts `PREVIEW` therefore holds the last pull request's version of a rule, which is not the committed object and is not drift.

- **Two expectations on PREVIEW tenants.** For a rule with an inflight shard, drift compiles the rule twice: from the committed object, and from the shard's object. The shard is applied with the overlay rule of [workspace](../specs/workspace.md#inflight-preview-shards): a higher `metadata.version`, or an equal one in a wrapped shard. A held body that matches the committed expectation is `in_sync`. One that matches only the shard's is `inflight`, and the finding names the shard's `change.number`, `change.url` and `written_at`.
- **Matching neither is drift.** The finding is `drifted`, with its differences against the committed expectation, and the shard's differences beside them, so an edit made on top of a preview is visible.
- **New rules from a pull request.** A rule that exists only in a shard is expected on PREVIEW tenants and is reported `inflight` when held. It is not left for unmanaged discovery. On platforms that assign ids, a CI PREVIEW deploy never creates a rule without a binding ([deployment state](../specs/deployment-state.md#deploy-decisions), row 6), so those rules do not occur there.
- **RELEASE tenants never take a shard.** A tenant that accepts only `RELEASE` receives only the default branch. A pull request's version found there is `drifted`.
- **A tenant that accepts both** (`UNIVERSAL`, or a tenant listed under both strategies) is a production tenant for this rule and takes no shard (unresolved question 2).
- **Stale shards.** A shard whose pull request closed without merging stays until `generate inflight prune` removes it, and would hide drift for ever. Drift reports a shard older than `inflight_max_age` (default 14 days, by `written_at`) as `stale_inflight` beside the finding. Its rule is then compared with the committed object alone.

### 8. The command

#### 8.1 Usage

```text
opentide drift [--strategy PREVIEW|RELEASE]… [--platform P]… [--tenant T]… [--kind K]…
               [--format text|markdown|json] [--output FILE] [--allow-drift]
```

- `--kind` limits the comparison to object kinds (12): `rule`, `sysdig_falco_definition`, `sysdig_policy_membership`, `sysdig_policy_name`. The default is every kind the platforms in scope register.

- `--format markdown` and `--format json` print the report as the whole of stdout, or write it to `--output`.
- `--output` with `--json` keeps the command's envelope on stdout and writes the report to the file. This is the form CI uses.
- `--allow-drift` reports drift but exits 0.

#### 8.2 Exit codes

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every compared object is `in_sync` or `inflight`. |
| 0 | `skipped` | | Nothing could be compared: every expectation is `unsupported`. |
| 1 | `issues` | `drift_found` | At least one object is `drifted`, `missing`, `lingering` or `not_deployed`. With `--allow-drift`: exit 0, status `issues`. |
| 1 | `failed` | `drift_incomplete` | No drift, but some objects are `unreadable` or `not_reached`. |
| 2 | `failed` | `drift_policy_invalid` | `drift.toml` does not read, or two of its rules match one field at the same specificity (13). |
| 2 | `failed` | `usage_*` | A usage error. |
| 2 | `failed` | the cause's own code | Any other failure that kept the comparison from running or its report from being written: the configuration does not load, the dry run fails, `output_not_written`. Exit 1 always means a finished comparison. |

#### 8.3 Output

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
    "inflight": null, "reason": null
  }, {
    "kind": "sysdig_falco_definition", "platform": "sysdig", "tenant": "sysdig-eu3",
    "key": {"kind": "list", "name": "ci_runners", "append": false},
    "remote_id": "7311", "state": "drifted",
    "differences": [{"path": "items", "kind": "changed", "expected": ["gitlab-runner", "buildkite-agent"],
                     "observed": ["gitlab-runner", "buildkite-agent", "jenkins-agent"],
                     "direction": "repository", "expressible": true}],
    "inflight": null, "reason": null
  }]
}
```

`findings` lists every object that is not `in_sync`. Each carries its `kind`. A rule is named by its `uuid`; another kind is named by its own key, such as a Falco entry's `{kind, name, append}` or a membership's rule uuid and policy id. Each difference carries:

- both values, `expected` (what the repository would send) and `observed` (what the tenant holds);
- `direction`: the one that would apply under the run's `--to` and the drift policy (13), or `null` when none applies;
- `expressible`: whether a write-back can hold the observed value (14.3). It is `false` for a field whose reverse mapping does not exist yet.

The Markdown report has these parts, in order:

- it starts with the line `<!-- opentide-drift -->`, so CI can find the issue it opened before;
- a title, such as "2 objects out of step", "3 objects could not be read" or "tenants in sync";
- a table per tenant counting each state;
- a section per state listing its objects by kind, each with a table of the fields that differ and the direction that would apply; a path is printed in code spans with its backticks escaped, since a tenant chooses its keys;
- a footer saying that nothing was written to any tenant.

### 9. Safety

#### 9.1 Read-only by construction

The read-back interface has one operation, read one object by its key. Each implementation calls only its connector's read endpoint (11, 12). A test greps every read-back module for the platform's write calls and fails if one appears.

`opentide drift` holds no writer. `opentide drift fix` lives in its own module, which calls `opentide deploy` for the tenant and the write-back for the workspace (14). The same test fails if the `drift` command's module reaches either.

#### 9.2 Credentials

Drift uses the tenant's `setup` credentials, as deploy does. Tenants MAY set read-only credentials for drift, the same `[tenants.<check>]` override RFC 0023 proposes for backtests (unresolved question 4). The nightly job maps only the credentials of the platforms in its scope.

#### 9.3 Redaction

Reports become issues, which everyone who can read the repository can read. A report:

- MUST NOT print paths the profile marks `secrets`;
- MUST cut values at 240 characters;
- MUST print differences only, never whole bodies;
- MUST give a `reason` as the error's class and HTTP status with a fixed message (`refused (HTTP 403)`), never the vendor's response text or the request URL, which carry subscription, workspace, project and principal ids;
- SHOULD redact resource ids that embed account identifiers, such as ARM ids with subscription ids;
- SHOULD redact person identifiers, such as Kibana `created_by`, Datadog `creator` and Defender `createdBy`.

Rule names and queries are already in the repository, so the report adds no new exposure.

#### 9.4 Fix mode

`opentide drift fix` writes, so it carries the safety of the writer it calls:

- **Dry run by default.** Without `--yes` it reads, decides and prints what it would do, and writes nothing.
- **Tenant writes are deploys.** Toward the tenant, the only writer is `opentide deploy`, narrowed to the fixed objects (14.2). That brings preflight, the write check, `max_changed_rules`, the persistence of deployment state, the CI rules on bindings, and the order of definitions around rules. A fix cannot do what a deploy of the same objects would refuse.
- **Repository writes are reviewed.** Toward the repository, the write-back edits only fields with a reverse mapping (14.3) and is gated on `opentide validate`. In CI it never commits to the default branch. It pushes a branch and opens a pull request, which is reviewed like any other change.
- **One direction per object per run.** A run never writes an object both to the tenant and to the repository.
- **Deletion needs a flag.** No fix deletes an object on either side without `--delete` (14.4). On the tenant side it also needs opentide's ownership marker on the object.

### 10. CI

#### 10.1 The job

Drift is a property of the tenants, not of a change. The generated job:

1. **Trigger.** Runs on a schedule and by hand, on the default branch only. It MUST NOT run on a push, a pull request or a merge request.
2. **Wait.** Waits for a deploy in progress, so it never reads a tenant halfway through a write. It joins the deploy jobs' serialisation for its scope:
   - GitHub: the deploy's concurrency group, where the generated pipeline has one (unresolved question 5);
   - GitLab: `resource_group: opentide-production`, plus `opentide-staging` in `PREVIEW` scope;
   - Azure: the production stage's exclusive lock.
3. **Check out.** Checks out the default branch's tip. The tip holds the production write-back (bindings and promoted statuses) and the inflight shards.
4. **Prune.** In `PREVIEW` scope, runs `opentide generate inflight prune` in its own workspace first, without committing, so that a shard a merge already superseded never stands in for the committed object.
5. **Compare.** Runs `opentide --json drift --strategy <scope> --format markdown --output opentide-reports/drift.md > opentide-reports/drift.json`.
6. **Report.**
   - Exit 1, with the Markdown report written: opens or updates one issue labelled `opentide-drift`, with the Markdown as its body and a comment per run while drift persists.
   - Exit 0 with status `passed`: closes that issue.
   - Exit 0 with status `skipped` (nothing could be compared): leaves the issue alone. A run that compared nothing never says the tenants are in sync.
   - Exit 2, or exit 1 without a report: fails the job and leaves the issue alone.

   The Markdown also goes to the job summary, and both reports are kept as an artifact.
7. **Fix.** The job never fixes toward a tenant: a deploy to production stays the production deploy's job. With `--drift-fix-pr` (off by default), it also runs `opentide drift fix --yes` for the findings whose drift policy says `repository` (13). It pushes the write-back to a branch `opentide/drift-fix-<date>` and opens or updates one pull request labelled `opentide-drift-fix`. A finding the policy leaves to the tenant, or to no direction, stays in the issue.

#### 10.2 Options

| Option | `setup ci` flag | Manual run input | Default | Effect |
|--------|-----------------|------------------|---------|--------|
| Tenants | `--drift-strategy` | `strategy` | `RELEASE` | `RELEASE`: production only. `PREVIEW`: staging, with inflight. `all`: both. |
| Platforms | `--drift-platform`, repeatable | `platform` | every enabled platform | Limits the reads and the credentials mapped. |
| Tenant | none | `tenant` | every tenant in scope | One tenant, for a check after an incident. |
| Schedule | `--drift-schedule` | none | `17 3 * * *` UTC | The cron written to the file. GitLab keeps it in the pipeline schedule. |
| Issue | `--drift-issue` / `--no-drift-issue` | none | on | Off: the run only fails and keeps its reports. |
| Fix pull request | `--drift-fix-pr` | none | off | On: the findings whose policy says `repository` are written back on a branch, and a pull request is opened (10.1, step 7). |

The header's `regenerate with` line records the flags, and a regenerate keeps them, as with `--prune`.

#### 10.3 Per provider

| Provider | File | Trigger | Issue |
|----------|------|---------|-------|
| GitHub | `.github/workflows/opentide-drift.yml` | `schedule` and `workflow_dispatch` with the inputs of 10.2. `permissions: contents: read, issues: write`; `environment: production` | `gh`: one open issue labelled `opentide-drift` |
| Azure | `opentide-drift.yml` | `trigger: none`, `pr: none`, `schedules` on the default branch with `always: true`; runtime parameters for a manual run | none: the run fails and publishes the reports |
| GitLab | a `drift` job in `.gitlab-ci.yml`, with `environment: production` (and the staging environment in `PREVIEW` scope) so environment-scoped variables reach it | a pipeline schedule on the default branch with `OPENTIDE_DRIFT=true`; `OPENTIDE_DRIFT_STRATEGY`, `OPENTIDE_DRIFT_PLATFORM`, `OPENTIDE_DRIFT_TENANT` as schedule variables | the issues API with `OPENTIDE_DRIFT_TOKEN`; without it the job only fails |

**GitLab schedules.** The generated `workflow:rules` admit every pipeline on the default branch, so a schedule there runs the whole pipeline, `deploy_production` included. With `--drift`, every other job starts with a rule that excludes schedules. That rule SHOULD be emitted whether or not drift is on (unresolved question 6).

### 11. Platforms

#### 11.1 Read endpoints

| Platform | Read endpoint | Ownership marker (for 2.0) | Notes for its read-back |
|----------|---------------|----------------------------|-------------------------|
| `sentinel` | ARM `GET …/alertRules/{uuid}` | none: the uuid is the resource name | Durations in seconds; ARM defaults; ordered lists |
| `microsoft_defender` | Graph beta `GET /security/rules/detectionRules/{id}` | `opentide-` id prefix | `status: autoDisabled` is its own drift; tactics as sets |
| `splunk` | `GET saved/searches/<name>` (Atom) | description line `opentide rule <uuid>` | Booleans as `1`/`true`; check `disabled` even when not sent |
| `sentinel_one` | `GET /web/api/v2.1/cloud-detection/rules?ids=` | none | Ids near 1.9e18: never parse as floats |
| `crowdstrike` | `GET /correlation-rules/entities/rules/v1?ids=` | `comment` prefix | |
| `harfanglab` | `SigmaRule/{uuid}/`; YARA by name | none | |
| `carbon_black_cloud` | watchlist, report, IOC | report title | N+1 reads, cached per run; IOC order is not drift |
| `elastic` | `GET /api/detection_engine/rules?rule_id=` | tags | Per space; `revision` and `updated_by` as evidence |
| `sysdig` | rule and policies | none | Disabled means in no enabled policy |
| `bitdefender` | `getCustomRulesList` with `type: 1`, paged | `opentide:<uuid>` tag | `type` defaults to exclusions |
| `graylog` | `GET /api/events/definitions/{id}` | `opentide.<uuid>` tag (7.2+) | Notification aliases need a tenant compile (4.4) |
| `exabeam` | `GET /correlation-rules/v2/rules/{id}` | description line | `autoDisabled`; 100 requests a minute |
| `google_secops` | rule and its `RuleDeployment` | none | Compare the latest revision only, never `revisionId` |
| `datadog` | `GET /api/v2/security_monitoring/rules/{id}` | `opentide_uuid:` tag | Owned keys only; tags as a set |

#### 11.2 Deploy defects that drift exposes

Drift reports these every night, because a redeploy does not repair them. They are opentide issues, not spec changes, listed so the capability matrix does not overclaim:

1. Splunk's unchanged check ignores `disabled`, so a search disabled by hand counts as unchanged.
2. Defender's update never clears `recommendedActions`.
3. CrowdStrike's PATCH drops nulls, so removed tactics and techniques stay.
4. Sentinel and Elastic keep fields the repository no longer sends.
5. HarfangLab YARA rules are created without an id but deleted by uuid.

A platform's `drift` capability becomes `yes` only once its read-back and parity fixtures land and the defects on its row are fixed.

#### 11.3 Plugins

`PlatformPlugin.inspect(remote_id) -> dict | None` is optional. A plugin without it is `unsupported`. A plugin with it supplies its profile as data.

### 12. Object kinds

#### 12.1 What a kind defines

Rules are one kind of deployed object. A platform registers each kind it deploys, with:

| Part | What it is |
|------|------------|
| **Key** | How one object of the kind is named on a tenant, and how the repository names it. |
| **Expected** | What the next deploy would send for it, from the dry run. |
| **Held** | Its read from the tenant, by the remote id deployment state records. |
| **In sync** | When the next deploy would send it nothing: the deploy's own unchanged check for the kind, with parity fixtures (4.1). |
| **Directions** | Which of `tenant` and `repository` the kind supports (13). |
| **Reverse mapping** | For each field, the repository text a held value writes back to, or "not expressible" (14.3). |

The states of section 6 apply to every kind. `missing`, `lingering` and `not_deployed` mean the same for an entry or a membership as for a rule.

#### 12.2 The starting kinds

| Kind | Platform | Key | In sync when | Read | Directions |
|------|----------|-----|--------------|------|------------|
| `rule` | every platform with a read-back (11) | the rule's uuid | the deploy's unchanged check, through the platform's profile (4) | the platform's read endpoint (11.1) | both |
| `sysdig_falco_definition` | `sysdig` | `{kind, name, append}` on a tenant, as the state file `.opentide/states/sysdig-falco/<tenant>.json` keys it | the entry's own condition (trailing white space ignored) or items (in order) equal those the file's enabled entry for that tenant would send ([sysdig-falco 1.0, Lifecycle](../specs/platforms/sysdig-falco-1.0.md#lifecycle)) | `GET /api/secure/falco/macros/{id}` (lists likewise) | both |
| `sysdig_policy_membership` | `sysdig` | a rule's uuid and a policy id, on a tenant | reconcile would join and leave nothing: each desired policy holds the rule, and no policy deployment state records for it has lost it ([sysdig-1.1, Reconcile](../specs/platforms/sysdig-1.1.md#reconcile)) | `GET /api/v2/policies/{id}`, its `ruleNames` | both |
| `sysdig_policy_name` | `sysdig` | a policy id of `tenants.setup.policies` | the policy's name on the tenant equals the `name` label in `sysdig.toml` (`sysdig_policy_renamed`) | `GET /api/v2/policies/{id}` | `repository` only: opentide never renames a policy |
| `splunk_search_macro` | `splunk` | the macro's stanza name | once deploy writes macros (opentide#3554) | `GET configs/conf-macros/<name>` (unverified) | both, when it lands |

- **Falco definitions are per tenant.** One entry of `sysdig-falco.toml` may name several tenants. Its finding is per tenant, and a write-back that would change the entry for one tenant only is not expressible without splitting the entry (14.3).
- **A membership is not a rule.** A rule whose body is in sync but which a policy no longer holds is `in_sync` as a `rule` and `drifted` as a `sysdig_policy_membership`. A membership a person added by hand, which deployment state does not record, is not drift. Deploy leaves it alone and warns `sysdig_policy_unrecorded`, and drift reports it as information, not as a finding.

#### 12.3 Adding a kind

A kind is added by registering it for a platform, with the parts of 12.1, parity fixtures for its in sync, and reverse fixtures for each field it writes back. It is reported only once those exist. Until then, its objects are `unsupported`, never `in_sync`.

### 13. Directions and the drift policy

#### 13.1 The two directions

| Direction | The truth | Resolution |
|-----------|-----------|------------|
| `tenant` | the repository | The tenant is realigned with the repository: a narrowed deploy of the drifted objects (14.2). |
| `repository` | the tenant | The workspace is updated to hold what the tenant holds: a write-back (14.3). |

A finding with no direction is only reported. That is the default: without `--to` and without a drift policy, `drift fix` changes nothing and lists every finding as having no direction.

#### 13.2 The drift policy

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

- **Keys.** `kind` is required; `platform`, `tenant` and `fields` narrow it; `direction` is `report`, `tenant` or `repository`.
- **Matching.** Each difference takes the direction of the most specific rule that matches it. Specificity is, highest first: fields, then tenant, then platform, then kind alone, then `default`. Two rules at the same specificity that both match one difference are `drift_policy_invalid`, and the run stops before anything is compared.
- **Kinds that support one direction.** A rule that sets `tenant` for `sysdig_policy_name` is `drift_policy_invalid`.
- **The run wins.** `drift fix --to tenant|repository` sets the direction for the whole run and ignores the policy. `--to report` lists without fixing.
- **Missing, lingering and not deployed** take the direction of the object's kind, platform and tenant. No field applies to them.

### 14. Fix mode

#### 14.1 The command

```text
opentide drift fix [--to tenant|repository|report] [--strategy …]… [--platform P]… [--tenant T]… [--kind K]…
                   [--delete] [--select KEY]… [--yes] [--format text|markdown|json] [--output FILE]
```

`drift fix` runs the comparison of `opentide drift` first, then resolves each finding in its direction. It is a separate subcommand, not a flag on `drift`, so that `opentide drift` holds no writer (9.1). Without `--yes` it is a dry run: it prints, per finding, the direction and the action it would take, and writes nothing.

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every finding was resolved, or nothing drifted. |
| 0 | `planned` | | A dry run (no `--yes`): the plan is printed, nothing is written. |
| 1 | `issues` | `drift_unresolved` | Some findings had no direction, or held a value the repository cannot express. Everything else was resolved. |
| 1 | `failed` | `drift_fix_failed` | A deploy or a write-back failed. What landed is reported, and the rest is left as it was. |
| 1 | `failed` | `drift_fix_invalid` | The write-back would fail `opentide validate`. Nothing was written to the workspace. |
| 1 | `failed` | `drift_incomplete` | Some objects could not be read, so they were neither compared nor fixed. |
| 2 | `failed` | `usage_*`, `drift_policy_invalid` | A usage error, or a policy that does not read. |

The `--json` envelope's `data.fixes` lists one entry per finding: `kind`, the object's key, `platform`, `tenant`, `state`, `direction`, `action` and `result`. The `action` is one of `deploy`, `write_back`, `delete`, `import` or `report`. The `result` is one of `planned`, `applied`, `failed`, `not_expressible` or `no_direction`. A write-back also lists the `files` it changed and the paths in each. A tenant fix carries the deploy's own rows for the objects it sent.

#### 14.2 Toward the tenant

A fix toward the tenant is `opentide deploy` of exactly the drifted objects, with the strategy that deploys to that tenant:

- rules, by `--uuid`;
- Falco definitions, by their key on the tenant, a selector deploy gains for this purpose ([deployment](../specs/deployment.md), unresolved question 10);
- a membership, by the rule's uuid on that tenant. Reconcile joins and leaves what is missing.

Everything deploy does applies: preflight, the write check, the order of definitions around rules, `max_changed_rules`, and the refusal to create in a run that cannot keep its id. A narrowed deploy never deletes a definition (sysdig-falco 1.0, Lifecycle), so a `lingering` definition is deleted only by a full run, which `drift fix` names and does not start itself. A `lingering` rule is deleted, since its status is already `DELETION`. A `missing` or `not_deployed` object is created, under the same rules as any create.

#### 14.3 Toward the repository

A write-back edits the workspace so that the next deploy would send what the tenant holds:

- **Only managed fields.** It changes only fields that have a reverse mapping: the inverse of what deploy compiles, per platform and field. Each reverse mapping has fixtures: a held value, the text it writes, and a test that compiling that text yields the held value again. The 1:1 fields come first:

  | Kind | Fields | Written to |
  |------|--------|------------|
  | `rule` | the query or condition, `enabled`, severity | the platform block of the rule's object (`configurations.<platform>`), or the rule's shared field where the platform compiles from it |
  | `sysdig_falco_definition` | a macro's condition, a list's items | the entry of `sysdig-falco.toml` for that tenant |
  | `sysdig_policy_membership` | the policy ids the rule is in | the block's `policies`, when the block sets them |
  | `sysdig_policy_name` | the policy's name | the `name` label of its `[[tenants.setup.policies]]` table in `sysdig.toml` |

- **Format-preserving.** Comments, key order, quoting and indentation are kept. Only the changed values are rewritten, and the rest of each file stays byte for byte.
- **Object versions.** A write-back to an object is an edit of it: `metadata.modified` becomes the day of the fix, and `metadata.version` rises as the object's spec says an edit does. A write-back to a configuration file changes no object.
- **Validated or nothing.** The whole write-back is applied to a copy of the workspace, and `opentide validate` must pass on it. If it fails, nothing is written (`drift_fix_invalid`), and the report names the finding that broke it.
- **Not expressible.** A held value the repository cannot hold is reported with `not_expressible` and never written. Examples are a field opentide does not send, a value outside the block's schema, a Sentinel query compiled from parts, a Sysdig rule's expanded macros, a membership in a policy the tenant chose by type (the block sets no `policies`), and a change to one tenant of an entry shared by several.
- **In CI**, the write-back is pushed to a branch and opened as a pull request. It is never committed to the default branch (10.1, step 7).

#### 14.4 Missing, lingering and unmanaged objects

| State | Toward the tenant | Toward the repository |
|-------|-------------------|-----------------------|
| `drifted` | deploy the object | write back its differing fields |
| `missing` | deploy creates it | only with `--delete`, and only when deployment state records the object, proving opentide deployed it: the object's block for that tenant is removed. Without the flag, reported |
| `lingering` | deploy deletes it, as its status asks | reported: keeping it means choosing a status, which is a person's decision |
| `not_deployed` | deploy creates it | reported |
| unmanaged (2.0) | deleted only with `--delete` and opentide's ownership marker on the object | imported only with the ownership marker or an explicit `--select`, as a new object. Never in bulk |

Deletion on either side always needs `--delete`. Import always needs a marker or a selection. Both depend on the ownership markers of 11.1 and on unresolved question 3.

### 15. Plan

| Phase | Delivers | Exit criteria |
|-------|----------|---------------|
| 0 | This RFC accepted; `specs/drift.md`; the capability column. | Maintainers' approval. |
| 1 | The prototype renamed `opentide drift`; Sentinel, Elastic and Datadog read-backs with parity fixtures; JSON and Markdown; the nightly job with the options of 10.2. | Fixtures in this repository; a live run on the maintainers' tenants. |
| 2 | Inflight reconciliation (7); tenant compile for placeholders (4.4); redaction of account and person ids (9.3). | Fixtures with shards, and a stale shard. |
| 3 | Read-backs for the other eleven platforms, one PR each, with the defects of 11.2 fixed first. | Parity fixtures per platform. |
| 4 | The Sysdig kinds: Falco definitions, policy membership, policy names (12.2). | Parity fixtures per kind. |
| 5 | The drift policy (13) and `drift fix` toward the tenant (14.2), with the deploy selector for definitions. | Policy fixtures; a fix dry run and a fix that matches a narrowed deploy. |
| 6 | Write-back of the 1:1 fields (14.3), with reverse fixtures; the fix pull request in CI. | Reverse fixtures per field; a write-back that fails validate and writes nothing. |
| 7 | Unmanaged objects: list endpoints, ownership markers, import and delete (drift 2.0). | A spec revision. |

## Drawbacks

- **Explanations can lag.** The verdict is the deploy's own check, so it cannot diverge; but a deploy change the profile does not follow leaves a drifted rule with no field named. The parity fixtures catch that, for the classes they cover.
- **Production credentials in a scheduled job.** The nightly job holds the same credentials as the production deploy, on a schedule rather than on a reviewed merge. Read-only credentials (9.2) are the mitigation; not every platform offers them.
- **Load.** One read per rule per tenant per night. On Exabeam (100 requests a minute) or Carbon Black (N+1 reads) a large catalogue takes minutes. List endpoints would be cheaper and come with 2.0.
- **Noise until the defects are fixed.** A platform with a deploy defect (11.2) reports the same drift every night. Its capability stays `no` until the defect is fixed.
- **Reverse mappings are a second mapping.** Every field a write-back can write needs an inverse of what deploy compiles, kept in step with it. Reverse fixtures catch a mismatch for the fields they cover, which is why write-back starts with the 1:1 fields only.
- **A policy can hide a decision.** A drift policy that sends a kind to `repository` takes console edits into the repository without a person looking at each. The pull request is where that look happens; a team that merges it unread has moved its source of truth to the console.
- **More kinds, more reads.** Membership reads one policy per policy id, and definitions one entry per state entry, on top of the rules.

## Alternatives

| Alternative | Why not |
|-------------|---------|
| **Raw JSON diff of the request and the response.** | Flags every rule on every platform (4.2). |
| **A per-field mapping table written separately from deploy.** | A second source of truth, which drifts from deploy's own comparison. Calling the unchanged check makes "in sync" mean exactly "nothing to deploy". |
| **The profile decides, kept in step by parity tests.** | The prototype did this; its profile diverged from two deploys within days (4.1). Parity tests only cover the classes someone thought of. |
| **Redeploy everything nightly.** | Overwrites console fixes that may be right, sends every rule, trips `max_changed_rules`, and reports nothing. |
| **Hash the deployed body and store it in deployment state.** | Cheap to compare, but says nothing about which field changed, needs a write on every deploy, and fails on any server-side normalisation. |
| **Run on every push to the default branch.** | Drift happens between pushes, and the production deploy just wrote every changed rule. A schedule finds what pushes cannot. |
| **Fix by writing to the tenant from drift itself.** | A second writer beside deploy, without its preflight, write check, ordering and state persistence. A narrowed deploy is the same write with all of them. |
| **One global truth: the repository always wins.** | Some teams tune in the console on purpose, such as Sysdig macro exceptions, or a Splunk search disabled during an incident. A per-kind, per-field policy says which, instead of forcing every console edit to be reverted. |
| **Fix in the nightly job.** | A scheduled job would deploy to production without a merge, or commit to the default branch without review. The job reports, and at most opens a pull request (10.1, step 7). |
| **`--fix` as a flag on `opentide drift`.** | It would put a writer in the read-only command, and the read-only test (9.1) could no longer hold. A subcommand keeps the two apart. |
| **Write back the whole held body.** | It would copy every server-written field and default into the repository, and lose the profile's work. Only fields with a reverse mapping are written, and the rest are reported. |
| **The vendors' own change logs (ARM activity log, Kibana rule history).** | Few platforms keep one, with different retention. They say who changed a rule, not whether it matches the repository. They may be a good source for the finding's evidence later. |

## Unresolved questions

1. **Tenant compile.** Should 1.0 compile with tenant reads, so Graylog notification aliases and other `<tenant-read:…>` paths compare, at the cost of more reads per tenant?
2. **`UNIVERSAL` and shared tenants.** A tenant that accepts both strategies is treated as production and takes no shard (7). Is that right for teams that deploy pull requests to their only tenant?
3. **Unmanaged objects.** Should 2.0 report every object on a tenant that carries opentide's ownership marker but is not in the repository? Should it report unmarked objects at all, and which list would that be? Import needs a marker or `--select`, and deletion needs `--delete` plus a marker (14.4). Is a marker enough for deletion on platforms whose marker a console user can copy (a tag, a description line)?
4. **Read-only credentials.** One override shared with RFC 0023 (`[tenants.readonly]`), or one per check?
5. **GitHub serialisation (unverified against the spec).** [deployment-state](../specs/deployment-state.md#continuous-integration) requirement 1 says GitHub's production job MUST NOT be in a `concurrency` group, because GitHub cancelled pending runs. opentide's current pipelines use groups with `queue: max`, which keeps every pending run. The spec and opentide should be reconciled first. Drift then waits on whatever serialises the deploy.
6. **The GitLab schedule fence.** Should `setup ci` always emit the rule that keeps deploy jobs out of scheduled pipelines? Today a schedule on the default branch deploys to production. That is a fix to the deployment spec, separate from drift.
7. **Defender's `autoDisabled` and Exabeam's `autoDisabled`.** Are these drift (`drifted` on `enabled`), or a state of their own (`disabled_by_platform`) whose advice differs? A write-back must never take a platform's own disable into the repository as `enabled: false`. *Position:* not expressible.
8. **Policy precedence.** Is fields, then tenant, then platform, then kind the right order (13.2)? A rule naming a tenant and no field might be meant to beat one naming a field on every tenant.
9. **`missing` toward the repository.** Removing the object's block for that tenant (14.4) keeps the rest of the object. Should it instead set a status whose strategy is `INERT`, which keeps the block for a later return?
10. **The deploy selector for definitions.** A narrowed deploy today selects rules (`--uuid`, `--file`). A fix toward the tenant needs one Falco entry on one tenant. Is that a new `deploy --definition <kind>:<name>[:append]` flag, or is it internal to `drift fix`? A narrowed run also never deletes a definition, so a `lingering` entry is fixed only by a full run.
11. **Shared entries.** A write-back of a change on one tenant to an entry of `sysdig-falco.toml` that names several tenants is not expressible (14.3). Should `drift fix` offer to split the entry, with `--split`, instead?

## References

- [opentidehq/specifications#123](https://github.com/opentidehq/specifications/issues/123), the spec-change issue
- opentidehq/opentide branch `claude/charming-newton-j36p29`: the prototype, its design note `docs/internal/drift.md` and its parity tests
- opentide#1711, the deploys' read-before-write check that defines "unchanged"
- [opentidehq/opentide#3555](https://github.com/opentidehq/opentide/issues/3555), the brief for object kinds, directions and fix mode; opentide#3554, Splunk search macros
- [sysdig-1.1](../specs/platforms/sysdig-1.1.md) (Reconcile, tenant policies) and [sysdig-falco 1.0](../specs/platforms/sysdig-falco-1.0.md) (entries and their state file), the Sysdig kinds
- [workspace: inflight preview shards](../specs/workspace.md#inflight-preview-shards); [deployment state](../specs/deployment-state.md); [deployment](../specs/deployment.md#strategy-semantics)
- Microsoft Sentinel: [Alert Rules - Get](https://learn.microsoft.com/en-us/rest/api/securityinsights/alert-rules/get)
- Microsoft Defender: [Get detectionRule (beta)](https://learn.microsoft.com/en-us/graph/api/security-detectionrule-get?view=graph-rest-beta)
- Splunk: [saved/searches/{name}](https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTsearch#saved.2Fsearches.2F.7Bname.7D)
- Elastic: [Retrieve a detection rule](https://www.elastic.co/docs/api/doc/kibana/operation/operation-readrule)
- Datadog: [Get a rule's details](https://docs.datadoghq.com/api/latest/security-monitoring/#get-a-rules-details)
- Graylog: [event definitions API](https://go2docs.graylog.org/current/interacting_with_your_log_data/event_definitions.html)
- Google SecOps: [rules.get](https://cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.rules/get), [getDeployment](https://cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.rules/getDeployment)
- Prior art: Terraform `plan` refresh and drift detection; Argo CD sync status (`Synced`, `OutOfSync`) and its ignore-differences rules, the model for profiles
