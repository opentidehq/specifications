# Carbon Black Cloud drift fixtures

**Every fixture here is synthetic.** None is a recorded answer of a Carbon Black
Cloud tenant. The report bodies in `held/` are modelled on the stand-in tenant
the deploy's cassettes use (`tests/cassettes/carbon_black/tenant.py`, itself
written from the Python suite's mocks), and the connector's own deploy code
(`crates/opentide-connectors/src/carbon_black.rs`). Which members a real tenant
adds to a report or an IOC (`link`, `field`, `visibility`, others) is not
established; see "Unverified" in the pull request that added them.

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `70f2bac1e76e2501d309f8ef69046e3b59bd001b` (`development`), `crates/opentide-connectors/tests/fixtures/drift/carbon_black_cloud/`. The only change is in `expected/`: each file is rewritten to the `state` form of [drift 1.6](../../../specs/drift.md#fixtures) (`state` replaces `in_sync`; `differences` is non-empty exactly when `state` is `drifted`). No case is added or changed.

## Layout

```text
compiled.json                the body a deploy hands the Deployer (own report)
compiled/shared-report.json  the same rule, its report shared with other rules
held/<case>.json             the report `GET .../reports/<id>` answers; `null`
                             when the watchlist holds no report of that title
expected/<case>.json         {"state", "differences"}
cases.json                   per case: "compiled", "disabled"
```

`state` is the outcome of the case (`in_sync`, `drifted`, `missing`,
`lingering`). A case lists differences only when it is `drifted`.

## What each case holds

| Case | Class | State |
|---|---|---|
| `as_deployed` | in sync | `in_sync` |
| `description_edited_by_hand` | field edited by hand | `drifted` |
| `query_edited_by_hand` | field edited by hand (the IOC's query) | `drifted` |
| `severity_lowered_by_hand` | field edited by hand | `drifted` |
| `tag_removed_by_hand` | field edited by hand | `drifted` |
| `value_added_on_the_tenant` | member added on the tenant (a second query value in the IOC) | `drifted` |
| `rule_absent` | rule absent | `missing` |
| `disabled_still_held` | a disabled rule: Carbon Black Cloud disables by deleting, so a held report lingers | `lingering` |
| `disabled_and_gone` | a disabled rule, absent | `in_sync` |
| `severity_read_as_a_float` | read-form quirk: `8.0` for `8` | `in_sync` |
| `timestamp_is_the_deploys_own` | read-form quirk: the report's `timestamp` is the deploy's | `in_sync` |
| `tags_in_another_order` | read-form quirk: tags are a set | `in_sync` |
| `members_the_tenant_writes` | read-form quirk: members a deploy sends back whole (`link`, `visibility`), an IOC without its `field` | `in_sync` |
| `shared_report_as_deployed` | a report shared with another rule: its IOC and tags are kept | `in_sync` |
| `shared_report_ioc_order` | IOC order is not drift | `in_sync` |
| `shared_report_keeps_a_higher_severity` | a shared report keeps the severity another rule raised | `in_sync` |
| `shared_report_ioc_removed_by_hand` | the rule's IOC taken out of a shared report | `drifted` |
| `shared_report_description_of_another_rule` | a deploy writes its own rule's description over a shared report's | `drifted` |
| `shared_disabled_ioc_still_held` | a disabled rule whose IOC is still in a shared report | `lingering` |
| `shared_disabled_ioc_gone` | a disabled rule whose IOC is out of the shared report | `in_sync` |

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/carbon_black_cloud/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.
