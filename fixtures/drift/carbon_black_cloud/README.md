# Carbon Black Cloud drift fixtures

**Every fixture here is synthetic.** None is a recorded answer of a Carbon Black
Cloud tenant. The report bodies in `held/` are modelled on the stand-in tenant
the deploy's cassettes use (`tests/cassettes/carbon_black/tenant.py`, itself
written from the Python suite's mocks), and the connector's own deploy code
(`crates/opentide-connectors/src/carbon_black.rs`). Which members a real tenant
adds to a report or an IOC (`link`, `field`, `visibility`, others) is not
established; see "Unverified" in the pull request that added them.

Copied from [opentidehq/opentide](https://github.com/opentidehq/opentide) at commit `824dfa336a6c6ddee2368761d0b0074566d48d02` (branch `fix/carbon-black-one-rule-one-report`, [opentide#3920](https://github.com/opentidehq/opentide/pull/3920)), `crates/opentide-connectors/tests/fixtures/drift/carbon_black_cloud/`, unchanged. Since [platform-carbon-black-cloud](../../../specs/platforms/carbon-black-cloud-1.0.md) 1.4 a rule is its own report, holding its IOC alone: the shared-report cases are gone (`compiled/shared-report.json`, `shared_*`), but for `shared_report_description_of_another_rule`, which now holds the report such a sharing left under the rule's own title, and the foreign-IOC cases below replace them.

## Layout

```text
compiled.json                the body a deploy hands the Deployer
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
| `ioc_member_set_on_the_tenant` | member added on the tenant (the IOC's `field`), which the deploy's `PUT` drops | `drifted` |
| `another_ioc_in_the_report` | the report holds another IOC after the rule's: a rule's report holds its IOC alone | `drifted` |
| `another_ioc_before_the_rules` | the same, before the rule's: IOC order is not drift | `drifted` |
| `another_ioc_in_place_of_the_rules` | the report titled with the rule's name holds another IOC and not the rule's | `drifted` |
| `shared_report_description_of_another_rule` | the rule's own report as a 1.3 shared report titled with its name left it: another rule's description, an extra tag and that rule's IOC beside its own, all three overwritten by a deploy | `drifted` |
| `disabled_report_holds_another_ioc` | a disabled rule's report, holding another IOC too: the disable deletes it | `lingering` |

The reverse fixtures in `reverse/` are synthetic too, copied from opentide `crates/opentide-compile/tests/fixtures/drift/carbon_black_cloud/reverse/` at commit `71e1961c31ed947073ef578691924520da53b921`.
