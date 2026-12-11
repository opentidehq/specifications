---
spec: drift
version: "1.0"
schema_id: null
status: normative
supersedes: null
---

# Drift detection

## Summary

Rules drift from the repository between deploys: a rule edited, disabled or deleted in a console, a `REMOVED` rule still running, a deploy that failed part way. **Drift detection** (`opentide drift`) reads each rule back from every tenant the repository deploys it to and reports every rule that is not what the next deploy would leave there. It only reads; it never writes a tenant.

A rule is **in sync** on a tenant exactly when the next `opentide deploy` would send that tenant nothing for it. Every deploy already reads a rule before it writes it and skips the write when the tenant holds what it would send. Drift detection reuses that check, so drift and deploy cannot disagree on whether a rule changed.

This spec was accepted with [RFC 0024](../rfcs/0024-drift-detection.md).

## Requirements

- An implementation MUST NOT create, update, enable, disable or delete anything on a tenant while detecting drift. The only calls it makes to a tenant are the reads a deploy makes before it writes.
- A rule MUST be reported `in_sync` on a tenant only when its deploy, run now with the same strategy, would send that tenant nothing for it.
- For a platform with a drift read-back, the comparison MUST be that platform's deploy unchanged check: equal exactly when the deploy would skip the write, different otherwise. It MUST agree with that check on every fixture under `fixtures/drift/<platform>/`.
- An implementation MUST NOT keep a second record of remote ids for drift. The remote id is the binding in [deployment state](deployment-state.md) on platforms whose tenants assign ids, otherwise the id the deploy derives.
- A rule that was not read, or whose platform has no read-back, MUST NOT be reported `in_sync`. It MUST be counted under its own state (`unreadable`, `not_reached` or `unsupported`).
- A tenant that accepts only `RELEASE` MUST be compared with committed objects alone. An inflight shard MUST NOT be applied to it.
- A report MUST NOT print a path the platform marks secret. It MUST print differences only, never whole bodies, and MUST cut every printed value at 240 characters.
- Dry-run placeholders (`<send-time:…>`, `<tenant-read:…>`, `<tenant:…>`) MUST NOT be compared as literal text.
- The exit code and `failure.code` MUST follow [Exit codes](#exit-codes).
- A generated drift job MUST run on a schedule or by hand, on the default branch only. It MUST NOT run on a push, a pull request or a merge request.

## Definition

### Terminology

| Term | Meaning |
|------|---------|
| **Expected body** | What a deploy would send for a rule to a tenant: the dry run's compiled body, after that tenant's [modifiers](modifiers.md). |
| **Held body** | What the tenant returns when the rule is read by its remote id. |
| **Remote id** | The id the rule has on the tenant: the binding in deployment state on platforms that assign ids, otherwise the id opentide derives (the uuid, `opentide-<uuid>`, the saved search name). |
| **Unchanged check** | The comparison a platform's deploy makes between the expected and the held body before it writes, which decides that the write is skipped. |
| **Difference** | One path the unchanged check found different: `changed`, `missing` (sent but not held) or `added` (held but not sent), with both values. |
| **Read-back** | A platform's implementation of reading one rule by its remote id. |
| **Inflight shard** | `.opentide/inflight/<uuid>.json`, an open pull request's version of an object ([workspace](workspace.md#inflight-preview-shards)). |

### The comparison

```text
expected = dry_run(rule, tenant)            # the body deploy would send
held     = read_back(platform, tenant, remote_id)
in_sync  ⇔ unchanged(expected, held)        # the deploy's own check
```

What a deploy sends is not what the platform returns: the server writes its own fields, fills defaults, rewrites durations and sorts lists. A raw diff of the two bodies flags every rule. Each platform's unchanged check already absorbs those differences, so drift reports only what a deploy would change.

A difference names the path at the depth the platform's check compares, and carries the expected and the held value at that path:

| Platform | Unchanged check absorbs | Difference paths |
|----------|-------------------------|------------------|
| `datadog` | Only the owned properties (`name`, `isEnabled`, `queries`, `cases`, `options`, `message`, `tags`, `groupSignalsBy`, `hasExtendedTitle`) are compared; the rest are the tenant's. An owned property the body leaves out holds Datadog's default. Tags as a set. Trailing whitespace in strings. What Datadog adds inside a property (`hasOptionalGroupByFields`, the anomaly and new value defaults). An anomaly rule's `evaluationWindow`. | An owned property: `options`, `isEnabled` |
| `sentinel` | ARM's own members (`etag`, `id`, `name`, `type`, `systemData`, `properties.lastModifiedUtc`). Empty values (`null`, `false`, `""`, `[]`, `{}`). ARM's defaults for a Scheduled rule (`triggerOperator: GreaterThan`, `triggerThreshold: 0`). Durations by their seconds (`PT01H00M00S` = `PT1H`, `P1D` = `PT24H`). Numbers by value. | A member of the rule, or of `properties`: `kind`, `properties.enabled` |
| `elastic` | What Kibana writes (`id`, `created_at`, `created_by`, `updated_at`, `updated_by`, `revision`, `version`, `immutable`, `rule_source`, `execution_summary`). Empty values. Kibana's defaults (`max_signals: 100`, `interval: 5m`, `from: now-6m`, `to: now`). Numbers by value. The fields a deploy copies from the tenant before it writes (`actions`, `exceptions_list`, `response_actions`, …) are copied the same way before comparing. | A top-level field: `enabled`, `query` |

A held member that the expected body does not send is a difference (`added`) only where the platform's deploy replaces the whole rule (Sentinel, Elastic). Datadog's deploy sends only owned properties, so a property the tenant owns is never a difference.

A path that holds a dry-run placeholder is not compared.

### The expectation

- **Which rules.** Drift runs the dry run of `opentide deploy --all --strategy PREVIEW --strategy RELEASE`, with deprecated rules kept. Each change it lists is one expectation: platform, tenant, uuid, status and action.
- **Present or absent.** An action that deploys or disables expects the rule present, enabled as the action says. An action that deletes (status strategy `DELETION`) expects it absent.
- **Remote id.** On platforms whose tenants assign ids, the binding from [deployment state](deployment-state.md). Elsewhere, the id opentide derives.
- **No binding.** A rule to deploy whose platform assigns ids and which has no binding on the tenant is `not_deployed`; nothing is read. A rule to disable or delete with no binding is skipped: there is nothing to find.
- **Scope.** `--strategy` limits the expectations to the tenants that accept that strategy, as `deploy` does. `--platform` and `--tenant` narrow further.

### States

| State | Meaning | Drift |
|-------|---------|:-----:|
| `in_sync` | The next deploy would send nothing. | no |
| `inflight` | On a tenant that accepts `PREVIEW` and not `RELEASE`, the held body matches an inflight shard's version ([Inflight](#inflight)). | no |
| `drifted` | Present, but the unchanged check finds a difference, `enabled` included. | yes |
| `missing` | Expected present, absent on the tenant. | yes |
| `lingering` | Expected absent (`DELETION`), still present. | yes |
| `not_deployed` | No binding on a platform that assigns ids: never deployed, or its state was lost. | yes |
| `unreadable` | The tenant answered but refused the read, or sent a body that could not be parsed. | not compared |
| `not_reached` | A credential is unset or the tenant did not answer. | not compared |
| `unsupported` | The platform has no read-back. | not compared |

`drifted` carries its differences. `unreadable`, `not_reached`, `not_deployed` and `unsupported` carry the reason, with secrets redacted.

### Inflight

The staging job deploys each pull request with `--strategy PREVIEW`, and `inflight_shards` commits that pull request's objects to `.opentide/inflight/`. A tenant that accepts `PREVIEW` therefore holds the last pull request's version of a rule, which is not drift.

- On a tenant that accepts `PREVIEW` and not `RELEASE`, a rule with an inflight shard is compiled twice: from the committed object and from the shard's object, applied with the overlay rule of [workspace](workspace.md#inflight-preview-shards). A held body that matches the committed expectation is `in_sync`. One that matches only the shard's is `inflight`, and the finding names the shard's `change.number`, `change.url` and `written_at`.
- A held body that matches neither is `drifted`, with its differences against the committed expectation.
- A rule that exists only in a shard is expected on those tenants and is `inflight` when held.
- A tenant that accepts `RELEASE` (only, or both strategies) takes no shard. A pull request's version found there is `drifted`.
- A shard older than 14 days (by `written_at`) is stale: the finding says so, and its rule is compared with the committed object alone.

### The command

```text
opentide drift [--strategy PREVIEW|RELEASE]… [--platform P]… [--tenant T]…
               [--format text|markdown|json] [--output FILE] [--allow-drift]
```

- `--format markdown` and `--format json` print the report as the whole of stdout, or write it to `--output`.
- `--output` with the global `--json` keeps the command's envelope on stdout and writes the report to the file. This is the form CI uses.
- `--allow-drift` reports drift but exits 0.

#### Exit codes

| Exit | `status` | `failure.code` | When |
|-----:|----------|----------------|------|
| 0 | `passed` | | Every compared rule is `in_sync` or `inflight`. |
| 0 | `skipped` | | Nothing could be compared: every expectation is `unsupported`, or there is none. |
| 1 | `issues` | `drift_found` | At least one rule is `drifted`, `missing`, `lingering` or `not_deployed`. With `--allow-drift`: exit 0, status `issues`. |
| 1 | `failed` | `drift_incomplete` | No drift, but some rules are `unreadable` or `not_reached`. |
| 2 | `failed` | `usage_*` | A usage error. |

#### Report

The `--json` envelope's `data`:

```json
{
  "summary": {"rules": 412, "in_sync": 405, "inflight": 3, "drifted": 1, "missing": 0,
              "lingering": 1, "not_deployed": 0, "unreadable": 0, "not_reached": 2, "unsupported": 0},
  "platforms": [{"platform": "sentinel", "supported": true, "tenants": ["prod", "staging"]}],
  "findings": [{
    "platform": "sentinel", "tenant": "prod",
    "uuid": "7f1c…", "name": "Suspicious LSASS access", "status": "PRODUCTION", "expect": "enabled",
    "remote_id": "7f1c…", "state": "drifted",
    "differences": [{"path": "properties.enabled", "kind": "changed", "expected": true, "observed": false}],
    "inflight": null, "reason": null
  }]
}
```

- `summary` counts every expectation under exactly one state; `rules` is their total.
- `findings` lists every expectation that is not `in_sync`.
- `expect` is `enabled`, `disabled` or `absent`.
- `inflight` is `null`, or `{"number", "url", "written_at", "stale"}` from the shard.

The Markdown report has these parts, in order:

1. the line `<!-- opentide-drift -->`, so CI can find the issue it opened before;
2. a title, such as "2 rules out of step", "3 rules could not be read" or "tenants in sync";
3. a table per tenant counting each state;
4. a section per state listing its rules, each with a table of the paths that differ;
5. a footer saying that nothing was written to any tenant.

### Credentials and redaction

Drift uses the tenant's `setup` credentials, as deploy does. Reports become issues that everyone who can read the repository can read. A report:

- MUST NOT print paths the platform marks secret;
- MUST cut values at 240 characters;
- MUST print differences only, never whole bodies;
- SHOULD redact resource ids that embed account identifiers, such as ARM ids with subscription ids;
- SHOULD redact person identifiers, such as Kibana `created_by`, Datadog `creator` and Defender `createdBy`.

### Continuous integration

`opentide setup ci --drift` adds a job that:

1. runs on a schedule and by hand, on the default branch only, never on a push, a pull request or a merge request;
2. waits for a deploy in progress, joining the deploy jobs' serialisation for its scope, so it never reads a tenant halfway through a write;
3. checks out the default branch's tip, which holds the production write-back and the inflight shards;
4. runs `opentide --json drift --strategy <scope> --format markdown --output opentide-reports/drift.md`;
5. on exit 1 opens or updates one issue labelled `opentide-drift` with the Markdown as its body, on exit 0 closes it, and on exit 2 fails and leaves the issue alone, where the provider has an issue tracker it can reach.

Its options are in [configuration](configuration.md#generated-drift-job).

### Platforms

The `drift` column of the [capability matrix](platforms/index.md#platform-capability-matrix) says which platforms have a read-back. Each one's read endpoint:

| Platform | Read endpoint |
|----------|---------------|
| `sentinel` | ARM `GET …/providers/Microsoft.SecurityInsights/alertRules/{uuid}` |
| `elastic` | Kibana `GET /api/detection_engine/rules?rule_id={uuid}`, in the tenant's space |
| `datadog` | `GET /api/v2/security_monitoring/rules/{id}`, the id from deployment state |

A platform without a read-back is `unsupported` until its read-back and its fixtures land.

## Relationships

- [RFC 0024](../rfcs/0024-drift-detection.md): the design, its alternatives and its plan.
- [deployment-state.md](deployment-state.md): the bindings drift reads, never writes.
- [deployment.md](deployment.md): strategies and statuses, which decide each expectation.
- [workspace.md](workspace.md#inflight-preview-shards): inflight shards, and the `drift` CI job.
- [configuration.md](configuration.md#generated-drift-job): the generated job's options.
- [platforms/index.md](platforms/index.md): the `drift` capability.

## Defaults & overrides

| Setting | Default |
|---------|---------|
| Strategies | `PREVIEW` and `RELEASE` from the command line; `RELEASE` in the generated job |
| Format | `text` |
| Value cut | 240 characters |
| Stale shard | 14 days by `written_at` |
| Schedule of the generated job | `17 3 * * *` UTC |

## Examples

Fixtures under [`fixtures/drift/`](https://github.com/opentidehq/specifications/tree/main/fixtures/drift), one directory per platform with a read-back:

- `compiled.json`: the expected body;
- `held/<case>.json`: a held body per difference the platform's check absorbs or reports;
- `expected.json`: per case, the state and the differences (`path`, `kind`).

`scripts/test_rfc_0024.py` checks that each held body yields exactly its expected differences.

```text
opentide drift --strategy RELEASE --format markdown --output opentide-reports/drift.md
```

## History

| Version | Date | Notes |
|---------|------|-------|
| 1.0 | 2026-12-11 | First normative spec ([RFC 0024](../rfcs/0024-drift-detection.md), [specifications#123](https://github.com/opentidehq/specifications/issues/123), [opentide#3477](https://github.com/opentidehq/opentide/issues/3477)): the comparison is each platform's deploy unchanged check; nine states; JSON and Markdown reports; exit codes; read-only and redaction; the nightly job. Read-backs for Datadog, Sentinel and Elastic with fixtures. |
