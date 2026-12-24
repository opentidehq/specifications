# RFC 0050: Objective model 2.0

- **RFC:** 0050
- **Title:** Objective model 2.0: approaches that say what they detect, inside a scope the objective sets, and entities that every rule maps in one form
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-24
- **Extends:** question 2, opens `objective::2.0`
- **Spec:** on acceptance: [`specs/objects/objective-2.0.md`](../specs/objects/objective-2.0.md), [`specs/objects/rule-2.0.md`](../specs/objects/rule-2.0.md), [`specs/validation.md`](../specs/validation.md), and the platform specs of [section 8](#8-entities)
- **Issue:** [specifications#312](https://github.com/opentidehq/specifications/issues/312)
- **Depends on:** [RFC 0051](0051-visibility-2.0.md) (visibility 2.0), which defines record names and the answers about them
- **Builds on:** [RFC 0011](0011-signal-reuse.md) (reuse and coverage), [RFC 0012](0012-rule-document-shape.md) (`rule::2.0`)
- **Accepted together with:** the fields of [RFC 0046](0046-rule-unit-tests.md), [RFC 0049](0049-threat-model-2.0.md), [RFC 0051](0051-visibility-2.0.md) and [RFC 0052](0052-threat-simulation.md), registered in one release. What opentide does with the fields ships later, under each RFC
- **Related:** RFC 0049 (threat model 2.0: threats, procedures, relations, STIX), [RFC 0048](0048-linting.md) (linting: levels and groups), [RFC 0040](0040-query-contracts.md) (query contracts)

## Summary

`objective::2.0` is a draft that so far only renames `signals` to `requirements`. This RFC settles the rest
of the revision. An entry of an objective is an **approach**: one way to catch the threat. The objective
keeps its list of threats as its scope, and each approach says which of them, or which of their procedures,
it detects. A correlation is an approach of its own and replaces `composition`. Data names real records and
real alerts. opentide works out what is covered, what waits for data and what is left to build, and reports
an objective that has grown into several.

Entities become 20 kinds with roles, and each platform block of a rule maps its columns to them in one form.

## Motivation

We measured the 11 objectives, 40 signals and 8 rules of the public library with opentide 1.4.1.

- **Coverage is overstated.** A rule is credited with everything its objective lists. Shai-Hulud has seven
  rules, one for each signal, and each is credited with all 13 techniques. In comments inside their
  queries, the same rules name one to three each. opentide reports seven rules for Data Destruction, which
  no signal detects.
- **A bigger objective covers more.** We merged all 11 objectives into one and pointed the same eight rules
  at it. The techniques with a rule went from 18 to 63 of 65, and nothing was reported.
- **Correlation cannot be checked.** Nine of the 11 objectives mean their signals to be combined. Seven say
  by which host, account or address, and in four of those at least one signal does not carry it. Two give a
  time limit.
- **A shared file describes one environment.** `availability` says `Partial` on 31 of 40 signals, without
  saying where.
- **Entities get lost.** The signals of the eight public rules promise 36 entities. The queries return 26
  of them, and 11 reach the alert.

## Detailed design

### 1. `objective`

```yaml
name: Detect LINE VIPER ICMP covert channel on network devices
metadata:
  uuid: d8372ac1-2740-4cb2-b834-2e1622380b7b
  schema: objective::2.0
  version: 2
  created: "2026-06-18"
  modified: "2026-12-23"
  tlp: clear
objective:
  priority: Critical
  type: Threat
  threats: [b6175f16-2b61-4116-bd97-de54b02b197e]        # LINE VIPER
  description: |
    LINE VIPER takes orders in ICMP packets sent through a VPN session and answers over raw TCP.
  approaches:
    - name: Unusual ICMP to the ASA's LAN interface from a VPN client
      uuid: baad1929-d23a-4a58-a269-e49244a22ea6
      description: Echo requests with large or random payloads, and no echo reply.
      detects: [2a5faf22-c526-4d49-81b9-6a7b895de58b]    # its procedure: tasking over ICMP
      data:
        - description: ICMP with payload size, between VPN clients and the LAN interface
          logs: [Zeek::conn]
      signal:
        severity: High
        entities: [Target::Host, Source::IP]
      tunables:
        - name: Payload size
          description: Start at 64 bytes, the size a ping tool sends
    - name: Raw TCP from the ASA itself to a high port
      uuid: 4d828106-7e97-4830-8e49-2454a84a0621
      description: A connection the ASA opens itself, to no known management or update server.
      detects: [2a5faf22-c526-4d49-81b9-6a7b895de58b]
      data:
        - description: Flows whose source is the ASA's own address
          logs: [NetFlow::flow, Zeek::conn]
      signal:
        severity: High
        entities: [Host, Target::IP]
    - name: ICMP tasking answered over TCP by the same device
      uuid: 6f0c4a52-3d1b-4c8e-9a57-b2e41d7f8c03
      description: Both halves of the channel on one ASA, the answer within two minutes of the order.
      correlates:
        approaches: [baad1929-d23a-4a58-a269-e49244a22ea6, 4d828106-7e97-4830-8e49-2454a84a0621]
        by: [Host]
        within: PT2M
        ordered: true
      signal:
        severity: Critical
        entities: [Host, Target::IP]
```

| Field | Type | Required | Default | Change from 1.1 |
|-------|------|----------|---------|-----------------|
| `priority` | string | yes | — | `Critical`, `High`, `Medium` or `Low`. Free text on 1.x |
| `type` | string | yes | — | None |
| `description` | string | yes | — | None |
| `threats` | list[UUID] | when `type` is `Threat` | `[]` | The **scope**. An entry is a threat or one procedure |
| `approaches` | list[definition \| binding] | yes, at least one | — | Was `signals` |
| `relations` | list | no | `[]` | New, as RFC 0049 defines it |
| `composition` | | | | Gone: [a correlation is an approach](#5-correlation) |
| `mitre_attack` | | | | Gone: computed from what the approaches detect |
| `investment` | | | | Gone: only printed, and it describes a team |

### 2. Approaches

An **approach** is one way to catch a threat, as a procedure is one way to carry it out. A **signal** is
only the alert that a rule raises.

A definition has exactly one of `data` and `correlates`. With `detectors` it may have neither
(`approach_data`).

| Field | Type | Required | Change from 1.1 |
|-------|------|----------|-----------------|
| `name`, `uuid`, `description` | string | yes | None. UUIDs stay |
| `detects` | list[UUID] | no | New: what it detects, [out of the scope](#3-what-an-approach-detects) |
| `data` | list of `{description, logs}` | see above | One entry for each kind of data. `description` is prose. `logs` is optional and holds record names of RFC 0051: any one of them will do |
| `correlates` | map | see above | New: [section 5](#5-correlation) |
| `detectors` | list[string] | no | Names a vendor's alert, `GuardDuty::Impact:IAMUser/CostHarvesting`, or a product |
| `signal` | `{severity, entities}` | yes | `severity` and `entities` moved here |
| `fidelity` | `{false_positives, blind_spots}` | no | New, with the names rule 2.0 uses. Without `platforms`, `frequency` and `tuning`, which belong to a rule |
| `tunables` | list of `{name, description}` | no | New: the values to set locally |
| `methodology` | string | no | Was required |
| `examples` | list | no | `link` is optional |
| `relations` | list | no | New, as RFC 0049 defines it |
| `data.availability`, `data.logsources`, `effort`, `parent` | | | Gone. The first is computed, the second names one workspace, the third depends on who builds it, and a relation replaces the last |

A binding is `reuse`, with an optional `detects` for what the reused approach detects in this objective.
Ownership, TLP, the library of definitions and indirect coverage stay as `objective::1.1` defines them.

### 3. What an approach detects

- An entry of `detects` MUST be in the scope: a threat or procedure that `objective.threats` names, or a
  procedure of a threat that it names (`detects_out_of_scope`).
- Naming a threat claims the threat itself. It MUST NOT claim its procedures. A procedure that is added
  later starts as undetected.
- A campaign, malware or tool in the scope is there for itself and its own procedures, not for what it
  `uses`. To detect a procedure of another threat, the scope has to name that threat or procedure. A campaign
  without techniques of its own credits a rule with none.
- Without `detects`, an approach stands for the scope when the scope has one entry. When it has several,
  the approach claims nothing, and `detects_not_said` says so.
- A correlation, or a binding of one, MUST NOT have `detects` (`correlation_detects`). It adds no coverage
  by itself. A rule that implements only the correlation is shown as detecting those procedures in
  combination.
- A binding is read in the objective it stands in, with that objective's scope. A rule that lists the
  approach itself is credited with what the definition says.
- A rule is credited with the techniques that the approaches it lists stand for. RFC 0049 defines which
  techniques a threat or a procedure stands for. The scope of the objective credits nobody with anything.
- `rule.mitre_attack`, when set, still wins whole. Which objectives a rule covers, directly and indirectly,
  does not change. Rules on `objective::1.x` inherit as they do today.
- When the records an approach names hold none of the traces that a procedure in its `detects` leaves,
  `detects_without_trace` says so. It is reported only when every `data` entry has `logs`, and a trace of the
  procedure has a `log`. Two names match when log and kind are the same, when one of them has no kind, or when
  opentide ships them as equal records.
- opentide MAY propose `detects` for an approach from the same comparison. It MUST NOT write it without being
  asked.

A rule may still list the whole objective, which claims all of its approaches. This is the one claim that
grows with the objective, so on an objective with several approaches it is reported as
`rule_implements_whole`.

### 4. An objective has one subject

| Where threats are named | Techniques with a rule, of 65, after merging 11 objectives | Reported? |
|---|---|---|
| On the objective, as today | 18 becomes 63 | No |
| On the approach only | 17 stays 17 | No |
| On both, as proposed | 17 stays 17 | Yes, as eight separate subjects |

The first row was measured with opentide 1.4.1 and the others with a draft. They count one technique less,
Data Destruction, because no approach detects it. The rules list their approaches in the last two rows.

Three checks keep an objective to one subject:

1. **Nothing outside the scope.** `detects_out_of_scope`. To grow, an objective has to add a threat to its
   list, where a reviewer sees it.
2. **Nothing listed for show.** An entry of the scope that no approach detects is `threat_not_detected`.
   For a threat with procedures, one of them is enough. For a campaign, malware or tool, so is something
   in the scope that it `uses`.
3. **The threats belong together.** Two entries of the scope are linked by a relation of RFC 0049 between
   them (`uses`, `delivers`, `precedes`, `enables` or `variant-of`, in either direction), by an approach
   that detects both, or by a correlation over approaches that detect them. `related-to` does not count. A
   procedure is linked to its threat, and a relation of a procedure counts for its threat too.
   When the links leave more than one group, `objective_not_one_subject` lists the groups.

There is no maximum size. All 11 public objectives pass the third check. When any two of them are merged,
it reports 51 of the 55 pairs. Three of the others are about the same implant, and in the last one a
relation joins the threats.

### 5. Correlation

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `approaches` | list[UUID], two or more | yes | Approaches of this objective, its own or reused. None is a correlation. |
| `by` | list[entity], one or more | yes | What must be the same in all of the signals. `Host` matches a host in any role, `Target::Host` only that one. |
| `within` | duration | yes | From the first signal to the last, both included. Longer than zero, in the form of `window` in rule 2.0 |
| `ordered` | boolean | no, `false` | The signals come in the order listed |
| `at_least` | integer, two or more | no, all | How many different approaches must signal. Not with `ordered`. |

A correlation is a definition: it says what has to be true, and not how to compute it. Google SecOps,
Datadog, Elastic, Splunk Enterprise Security and Sigma can each write such a rule for their own logs. A
product that receives the signals of several platforms MAY run the definition itself, without a rule. Both
follow this section. The approaches of a reused correlation are read in the objective that owns it.

**When it is met.** When there is one signal for each approach, or for `at_least` different ones, such that:

1. for **every** entity of `by`, one identifier has the same value in all of these signals;
2. no more than `within` lies between the first and the last of them;
3. with `ordered`, their times follow the order of `approaches`. Equal times are in order.

It is enough that such signals exist. Further signals of the same approaches change nothing, and one
approach never meets a correlation alone, however often it signals.

**What is a signal of an approach.** An alert of a rule that implements this approach and no other. A rule
that implements several cannot say which one it saw, so its alerts count for none, and
`correlation_shared_rule` says so while the objective is written. A built-in alert counts when `detectors` of
exactly one of the approaches names that alert.

**When two signals name the same entity.**

- An identifier that many entities share does not count: `nt_domain`, `dns_domain` and `upn_suffix`; the
  `name`, `path`, `command_line` and `sha256` of a process; the `name` of a file; the `path` of a service; the
  `command` of a task; the `name` and `value` of a registry entry; the `version` of a package; the `instance`
  of an application; the `name`, `image` and `pod` of a container; and everything of an email but its `id`.
- Values are compared without regard to ASCII case. An empty value matches nothing.
- `Host` in `by` takes a host in any role. A signal that names two hosts takes part once for each, and either
  may match.
- A lookup adds identifiers to a signal, such as the mail address that belongs to a SID. It is one in the
  rule, or one that the product declares, and gives what was true at the time of the signal. The added ones
  count like the signal's own. A product MUST NOT join signals on anything else.
- Every approach listed MUST name each entity of `by` in its `signal.entities` (`correlation_entity`).
- `correlation_identifier` says when the records of the approaches have no identifier in common that counts.
  Two of the five correlations in our test joined on a host that one log knows by address and the other by
  name, and could never match. A lookup solves it.

**Time.** A signal's time is that of the event, and not of the alert. For a signal about several events it
is the time of the last. The answer depends only on which signals there are, never on when or in what order
they arrived. A product MUST take in signals that arrive late, and MUST say for how long.

**One match.** Two sets of signals that meet the correlation, and share a signal seen from the same entity,
belong to the same **match**. So a match goes on for as long as new signals meet the correlation together with
one it already holds. It is identified by the correlation, the customer, the entities of `by` and its first
signal. A late signal can add to a match, move its start, or join two matches, which then keep the identity of
the earlier one. It never splits a match and never takes one away. A product that runs correlations reports
one match once. A rule on a platform MAY raise more than one alert for it.

**Customers.** Signals of two customers MUST NOT meet, and neither do those of staging and production. The
tenants of one customer on different platforms may, and that is what a correlation across platforms needs. A
product has to be told which tenants belong together. Until it is, each tenant stands alone.

### 6. Data and alerts

`logs` and `detectors` name what a product calls its own records and alerts, so they mean the same
everywhere. The visibility files of a workspace say which of them it has. A name opentide does not know is
reported as not checked, never as an error and never as missing.

- An alert of a product counts as "this product has an alert for it". It MUST NOT count as coverage: it can
  be switched off, or not be in the licence.
- An alert may be the data of a correlation. An approach with only `detectors` is written for that.

### 7. The state of an approach

opentide gives each approach the first state that applies:

| State | When |
|-------|------|
| `in_production` | A rule implements it, directly or through its objective, with an enabled block whose status deploys to production (`RELEASE`). Whether the last deploy worked is not part of it |
| `in_development` | A rule implements it |
| `built_in_alert` | [RFC 0051](0051-visibility-2.0.md#8-the-four-answers) answers `yes`, for at least one asset, for an entry of its `detectors` |
| `ready` | Its data is there, on at least one platform and tenant |
| `not_checked` | opentide cannot say whether its data is there |
| `waiting_for_data` | Its data is there on no platform |

- An alert that the workspace says it does not have, such as one of a plan nobody pays for, makes nothing
  `built_in_alert`. An entry of `detectors` that names only a product is asked for like a whole log.
- An approach with neither `data` nor `correlates` is never `ready`. Without its alert it is `not_checked`
  when RFC 0051 cannot say whether the alert is there, and `waiting_for_data` otherwise.
- A correlation without a rule is `ready` when enough of its approaches are in production with a rule of
  their own, or have a built-in alert, and `waiting_for_approaches` before that.

The list of `ready` approaches, highest priority first, is the work queue for an agent.
`opentide --json info approaches`, with an optional `--state`, prints it, and the MCP server and the explorer
show the same:

```json
{ "approaches": [ {
  "uuid": "baad1929-d23a-4a58-a269-e49244a22ea6", "objective": "d8372ac1-2740-4cb2-b834-2e1622380b7b",
  "name": "Unusual ICMP to the ASA's LAN interface from a VPN client",
  "priority": "Critical", "state": "waiting_for_data",
  "detects": ["2a5faf22-c526-4d49-81b9-6a7b895de58b"], "rules": [], "where": [],
  "missing": [ { "data": 0, "logs": ["Zeek::conn"], "answer": "not_declared" } ]
} ] }
```

`where` lists the platform, tenant and asset of each place that has the data. Entries of the same priority are
sorted by the UUID of the objective, then of the approach.

### 8. Entities

An entity is a kind, with an optional role in front. `Source::` and `Target::` are the roles. Without a role
it is the one that acts, or the place where it happens. An account that creates another is `Account`, and
the new one is `Target::Account`.

| Kind | Identifiers, the first is the one a bare column means |
|------|-------------|
| `Host` | `name`, `ip`, `fqdn`, `dns_domain`, `nt_domain`, `netbios_name`, `id`, `resource_id` |
| `Account` | `name`, `upn`, `upn_suffix`, `nt_domain`, `dns_domain`, `sid`, `id` |
| `Group` | `name`, `id`, `sid` |
| `Application` | `name`, `id`, `instance` |
| `Credential`, `Session` | `id` |
| `Mailbox` | `address` |
| `Container` | `id`, `name`, `image`, `pod` |
| `Resource` | `id`, `name` |
| `Process` | `name`, `command_line`, `path`, `id`, `sha256` |
| `File` | `name`, `path`, `sha256`, `sha1`, `md5` |
| `Package` | `name`, `version` |
| `Service` | `name`, `path` |
| `Task` | `name`, `command` |
| `Registry` | `key`, `name`, `value` |
| `Malware` | `name` |
| `IP` | `address` |
| `Domain` | `name` |
| `URL` | `url` |
| `Email` | `id`, `sender`, `recipient`, `subject` |

They replace the 35 words of `signal.entities::1.0`, which mix things with details, such as a port, and with
events, such as an API call. 2,395 of Microsoft's public Sentinel rules map entities. The 20 kinds hold
everything in all but one of them, and in 97% every identifier has a place. 297 of them name one kind twice,
and in at least 166 of those the two play different roles.

Each platform block of a rule has one map, `entities`, in its envelope:

```yaml
rule:
  implements:
    - 21a527de-8635-4187-87d4-c9e5f5c1badc   # Large encoded upload
  detection:
    microsoft_defender:
      entities:
        Host: { name: DeviceName, id: DeviceId }
        Process: { name: InitiatingProcessFileName, command_line: InitiatingProcessCommandLine }
        Target::IP: RemoteIP
        URL: RemoteUrl
```

- A column is written as the query returns it. Where the columns of a query are known, one it does not
  return is an error of the platform's own check, as today.
- A column that holds a list gives one entity for each value. Such an entity has only that identifier.
- An entity that an approach names and the map lacks is `rule_entity_missing`. `Host` is satisfied by a host
  in any role, and `Target::Host` only by that one. A map MAY hold more than the approach names. A block
  whose language returns no columns, such as YARA, is skipped, and so is an entry of `objective::1.x`.
- RFC 0051's `columns.<name>.entity` lets opentide propose the map.
- A log from a network sensor carries the sensor's name. The documentation MUST warn not to map it to a
  plain `Host`: in a public data set of attacks, all 936 network alerts named the firewall as host.

| Platform | What deploy sends from the map |
|----------|--------------------------------|
| `sentinel` | Entity mappings, three identifiers in each and ten in all. An entity with more identifiers is split, and its first one is repeated in each part, so that each part still says which entity it is. Of more than ten mappings the first ten are sent, in the order of the map |
| `microsoft_defender` | Entity mappings, in the form Microsoft Graph takes. Graph refuses a rule with more than four identifiers in one mapping when it is enabled, so the four that identify best are sent, in an order that the platform's spec gives |
| `splunk` | When the rule uses the risk action: `Host` as `system` and `Account` as `user`, both risk objects, if the block sets a score. Every other kind is a threat object, with the kind in lower case as its type |
| `graylog` | Event fields, named `host_name` or `target_host_name`. Never the event key: it decides which alerts `grace_period` holds back, so the block sets it |
| `elastic` | Highlighted fields |
| the other nine | Nothing: their rules have no field for it. opentide still uses the map |

- The spec of each of the five platforms gets a table from kind and identifier to the field it is sent as.
- What the map holds and a platform cannot take MUST be reported by `validate` and in the deploy plan, and
  MUST NOT be dropped without a word (`entity_not_sent`): an identifier without a place in that table, one
  over a limit, or a risk object without a score. The other nine platforms never cause this finding.
- The map replaces `entities` in the payload of `sentinel` and `microsoft_defender` on `rule::2.0`. A payload
  field that says the same on another platform wins when the block sets it.

### 9. What changes in `rule::2.0` and RFC 0040

No release registers `rule::2.0`, so the accepted spec is amended in place:

| Part | Change |
|------|--------|
| `rule.requirements` | Is `rule.implements`. The old name reads like what a rule needs in order to run |
| ATT&CK techniques, step 3 | A rule inherits from the approaches it lists, not from their owning objective |
| A platform block | Has `entities` |
| `searches[].parameters` | Goes. A placeholder names an entity and an identifier, `{{Host.name}}` or `{{Target::Account.sid}}`, and gets its value from the alert |
| `searches[].entities` | New, optional: the entities in the search's results |

- Text in double braces is a placeholder when it has the form `<word>.<word>`, with or without `<word>::` in
  front. Other text in double braces stays query text. The three `search_parameter_*` codes go. Two take their
  place, and `search_placeholder_position` stays:
  - `search_placeholder_unknown` (error): there is no such kind, role or identifier. It catches a typing
    mistake that would otherwise be sent as query text.
  - `search_placeholder_unmapped` (warning): no block of the rule maps that identifier.
- The rule for inserting a value stays, and matters more: the value now comes from an alert, so an attacker
  may have chosen it. It goes in as exactly one string literal, and where that cannot be established the
  search MUST NOT run. opentide has a proved escape table for KQL, Kibana KQL and Lucene today. A search in
  another language is shown and not run until its language has one.
- A search whose placeholder has no value in the alert MUST NOT run, and the product MUST say which one is
  missing. With several values the product MAY run it once for each.
- A later platform may let one block hold several named queries, each with a map of its own. A placeholder
  then puts the query's name in front: `{{vpn::Source::IP.address}}`. The name can be left out when only one
  query maps the identifier, or when the block requires the entity to be the same in all of them. Otherwise
  it is `search_placeholder_unmapped`. No query may be called `Source`, `Target` or like a kind of entity.
- RFC 0040 and `specs/contracts.md` take the new word, and the kinds and the map of section 8 wherever they
  read the entities of an alert: `a.entities(Host)`, `a.host.name` and the obligation on alert provenance.
  No query and no proof goes into an objective.

**What a search finds.** A search takes entities from the alert and often returns others: the hosts that ran
the same file, the accounts that used the same address. `entities` names them, in the form of a block's map:

```yaml
analysis:
  steps:
    - question: Did the same binary run on other hosts?
      searches:
        - name: Same binary elsewhere
          platform: microsoft_defender
          window: { before: P7D }
          query: |
            DeviceProcessEvents
            | where SHA256 == {{File.sha256}}
            | summarize count() by DeviceName
          entities:
            Host: DeviceName
```

- The rules for a block's map hold here too, except `rule_entity_missing`: a search promises nothing to an
  approach. A wrong column is a fault of the search, so it never holds back the deploy.
- An entity in the result is **related** to the alert by the step's question, and that is all it says. It is
  not a signal, and it is not suspicious for being there. A product MAY look up which signals the related
  entities have.
- The entity that the search was given is not a related one. Whether two are the same follows
  [section 5](#5-correlation).
- Without `entities` the search still answers its question for a reader, and leads to nothing else. A product
  MUST NOT guess the entities from the names of columns. opentide proposes the map from RFC 0051's
  `columns.<name>.entity`.
- Values from a result are as untrusted as those of an alert, and the same rule holds when one goes into
  another search.

### 10. Relations and STIX

RFC 0049 defines `relations` and the STIX export. An objective uses `complements` for one that covers the
other half of an attack, and `derived-from` for its source. ATT&CK is a mapping: ids stand on threats and
procedures only, and nothing here depends on ATT&CK's data components.

### 11. Validation

The binding codes keep their conditions and order. They become `approach_entry_mixed`, `self_approach`,
`duplicate_approach`, `approach_tlp` and `empty_approaches`. On a rule, `rule_requirement_duplicate` is
`rule_implements_duplicate`, and `requirement_covered_by_objective` is `approach_covered_by_objective`.

| Code | Level | When |
|------|-------|------|
| `threats_missing` | error | `type` is `Threat` and the scope is empty |
| `invalid_ref` | error | An entry of `threats` or `detects` is no threat and no procedure |
| `approach_data` | error | A definition has both `data` and `correlates`, or none of `data`, `correlates` and `detectors` |
| `detects_out_of_scope` | error | [Section 3](#3-what-an-approach-detects) |
| `correlation_detects` | error | A correlation, or a binding of one, has `detects` |
| `correlation_approach` | error | It names itself, a correlation, one approach twice, or one this objective does not have |
| `correlation_entity` | error | An approach does not name an entity of `by` |
| `correlation_at_least` | error | `at_least` is below two or above the number of approaches, or stands with `ordered` |
| `search_placeholder_unknown` | error | [Section 9](#9-what-changes-in-rule20-and-rfc-0040) |
| `search_placeholder_unmapped` | warning | [Section 9](#9-what-changes-in-rule20-and-rfc-0040) |
| `approach_log_unknown` | info | An entry of `logs` names a log, or a kind of a known log, that neither opentide nor the workspace knows ([RFC 0051](0051-visibility-2.0.md#3-records)) |

The hook and the pipelines that opentide generates run `--strict`, where a warning fails. An objective is
often written before its rules and its data exist, and a new procedure on a threat would otherwise break the
objectives that name it. So the other findings are lints of RFC 0048 at its level `advisory`: shown like a
warning, and never a failure. A team raises them in `lint.toml`. The first six are in a new check,
`objectives`, and the last three in its check `rules`.

| Code | Group | When |
|------|-------|------|
| `detects_not_said` | `hygiene` | No `detects`, and the scope has several entries or a threat with procedures |
| `threat_not_detected` | `hygiene` | [Section 4](#4-an-objective-has-one-subject) |
| `objective_not_one_subject` | `hygiene` | [Section 4](#4-an-objective-has-one-subject) |
| `detects_without_trace` | `reliability` | [Section 3](#3-what-an-approach-detects) |
| `correlation_identifier` | `reliability` | [Section 5](#5-correlation) |
| `correlation_shared_rule` | `reliability` | An approach of a correlation has rules, and each of them implements other approaches too |
| `rule_implements_whole` | `hygiene` | A rule lists an objective that has several approaches |
| `rule_entity_missing` | `triage` | [Section 8](#8-entities). A block with no map at all is RFC 0048's `entities_missing` instead |
| `entity_not_sent` | `triage` | [Section 8](#8-entities) |

`threat_not_detected` and `objective_not_one_subject` are reported only when at least one approach has
`detects`, so a migrated file with one threat stays without findings.

### 12. Migration

One `opentide migrate` rewrites the visibility files, then threats, objectives and rules, because each names
things of the ones before it. It runs only when asked, goes forward only, leaves UUIDs untouched, and writes
all files or none. A file that needs a person is named with the reason, and nothing is written until that is
settled in the old file: a `priority` that is none of the four words, a signal left without an entity,
`type: Threat` without threats, or a mapping of a rule that has no place in the new map.

| `objective::1.x` | What the command writes |
|---|---|
| `threats` | Unchanged. With several threats, each approach gets `detects` with all of them, so that nobody loses a claim. They are listed for review |
| `priority` | One of the four words, in any case |
| `mitre_attack` | Dropped. The command lists the ids that no threat has, and those the objective gains |
| `signals` | `approaches`, in the same order |
| `data.requirements` | One `data` entry |
| `composition` | Its text goes to the end of `description`. The command asks for the correlation unless the strategy is `Independent` |
| `severity`, `entities` | Under `signal`, each kind once, by the table below |
| `detectors` | `<technology>::<name>`, its description at the end of the approach's |
| `parent` | A `related-to` relation, reported |
| `availability`, `logsources`, `effort`, `investment` | Dropped, reported when set |

| Entity word of 1.x, without its group | Kind |
|---|---|
| `Account`, `User` | `Account` |
| `Hostname` | `Host` |
| `IP Address` | `IP` |
| `Process`, `Command Line` | `Process` |
| `File`, `File Hash` | `File` |
| `Domain`, `DNS Query` | `Domain` |
| `URL`, `Resource`, `Email`, `Service`, `Session` | The kind of the same name |
| `Registry Key/Value` | `Registry` |
| `Scheduled Task` | `Task` |
| `Token` | `Credential` |
| `Software` | `Package`, listed for review, because it may be an `Application` |
| `API Call`, `Authentication`, `Certificate`, `Device Type`, `Geolocation`, `Network Connection`, `Permissions`, `Port`, `Protocol` | Dropped and reported |

On a rule, the `entities` of a Sentinel or Defender block become the map.

We ran a draft on the 11 public objectives. All fit the new shape without an error. 122 of their 164 entity
words move by themselves, 8 become a `Package` that somebody has to look at, and 34 are dropped. The
techniques of the eight public rules do not change. Four objectives list fewer techniques than their
threats, and would claim more until somebody narrows `detects`.

### 13. What must be proved

A false claim of coverage looks exactly like a true one, and a correlation that misses an attack looks like
a day without one. So the functions that decide them need a proof. They pass the
[five rules](https://github.com/opentidehq/opentide/blob/development/.agents/skills/verus/SKILL.md)
for Verus, belong in the crate `opentide-workspace`, and MUST land with these contracts.

**1. `coverage::credited`: a rule detects what its approaches detect and is credited with the techniques of
that, all of them and nothing else, each once and in order.** Coverage, the ATT&CK ids that deploy sends, the
STIX export of RFC 0049 and the documentation all read this one function. `claims` is what each threat and
procedure stands for, from RFC 0049. Objects are interned before the call. Quantifier triggers are left out
here.

```rust
pub struct Approach { objective: usize, correlates: Option<Vec<usize>>, detects: Option<Vec<usize>> }
pub struct Workspace { scopes: Vec<Vec<usize>>, approaches: Vec<Approach>, claims: Vec<Vec<u32>> }

spec fn of(w: Workspace, a: int) -> Seq<usize> {
    let x = w.approaches@[a];
    let scope = w.scopes@[x.objective as int]@;
    if x.correlates is Some { Seq::empty() }
    else if x.detects is Some { x.detects->0@ }
    else if scope.len() == 1 { scope }
    else { Seq::empty() }
}
spec fn firsts<T>(s: Seq<T>) -> Seq<T> {           // without repeats, each at its first place
    if s.len() == 0 { s } else {
        let p = firsts(s.drop_last());
        if p.contains(s.last()) { p } else { p.push(s.last()) }
    }
}
spec fn all_things(w: Workspace, rule: Seq<usize>) -> Seq<usize> {
    if rule.len() == 0 { Seq::empty() } else { all_things(w, rule.drop_last()) + of(w, rule.last() as int) }
}
spec fn all_claims(w: Workspace, things: Seq<usize>) -> Seq<u32> {
    if things.len() == 0 { Seq::empty() }
    else { all_claims(w, things.drop_last()) + w.claims@[things.last() as int]@ }
}
spec fn detected(w: Workspace, rule: Seq<usize>) -> Seq<usize> { firsts(all_things(w, rule)) }
spec fn earned(w: Workspace, rule: Seq<usize>) -> Seq<u32> { firsts(all_claims(w, detected(w, rule))) }

fn credited(w: &Workspace, rule: &[usize]) -> (r: (Vec<usize>, Vec<u32>))
    requires w.wf(), forall|i: int| 0 <= i < rule@.len() ==> rule@[i] < w.approaches@.len()
    ensures r.0@ == detected(*w, rule@), r.1@ == earned(*w, rule@)
```

- `approaches` holds every entry of every objective, a binding with the objective it stands in. `rule` holds
  the definitions a rule lists, and all entries of an objective that it lists whole. `w.wf()` says that every
  index is in range.
- `None` means that the file does not have the key. An id that does not resolve is interned as a thing without
  techniques. It MUST NOT be dropped, from a scope or from `detects`: a scope of two with one bad id would
  become a scope of one, and give credit. An entry that `threats` repeats counts once.
- Each entry of an `objective::1.x` is an approach that detects one thing, made up for that objective. It
  stands for the techniques the objective reaches today, and is left out where threats and procedures are
  listed. An entry of a 2.0 objective that reuses a 1.x signal follows [section
  3](#3-what-an-approach-detects).

**2. `coverage::claims_object`: a test of a procedure is a test of a rule exactly when the rule claims the
procedure, or implements a correlation over an approach that does.** RFC 0052 chooses with it what to run. A
correlation adds no coverage, so without this function no simulation would ever test one.

```rust
spec fn exercises(w: Workspace, a: int, x: usize) -> bool {
    let c = w.approaches@[a].correlates;
    of(w, a).contains(x)
        || c is Some && exists|k: int| 0 <= k < c->0@.len() && of(w, c->0@[k] as int).contains(x)
}
fn claims_object(w: &Workspace, rule: &[usize], x: usize) -> (b: bool)
    requires /* as credited */
    ensures b == exists|r: int| 0 <= r < rule@.len() && exercises(*w, rule@[r] as int, x)
```

Three lemmas state what the definitions are for:

```rust
// A rule that lists approaches gains nothing from a longer scope or from a merge of objectives.
proof fn growth_earns_nothing(w: Workspace, v: Workspace, rule: Seq<usize>)
    requires grown(w, v), /* rule in range */
    ensures forall|x: usize| detected(v, rule).contains(x) ==> detected(w, rule).contains(x),
        forall|t: u32| earned(v, rule).contains(t) ==> earned(w, rule).contains(t)
// What a rule is credited with detecting can be tested.
proof fn credit_can_be_tested(w: Workspace, rule: Seq<usize>, x: usize)
    requires detected(w, rule).contains(x)
    ensures exists|r: int| 0 <= r < rule.len() && exercises(w, rule[r] as int, x)
// A threat that becomes a procedure of another stands for the same techniques, if it has its own list.
proof fn folding_earns_nothing(own: Seq<u32>, parent: Seq<u32>)
    requires own.len() > 0
    ensures claims(own, Some(parent)) == claims(own, None)
```

`grown(w, v)` holds when `v` has the same claims and approaches, with the same `detects`, and each approach's
objective has a scope in `v` that is the same or longer. The scope in `w` MUST NOT be empty: the first threat
of an objective is what gives an approach without `detects` its meaning. The last lemma fails for a threat
without techniques of its own, which would take those of its new parent.

The first lemma is why an approach without `detects` claims nothing in a scope of several. If it claimed
them all, each threat added to the list would add coverage to every rule. Verus refuses that version. The
lemma does not cover a rule that lists a whole objective: `rule` then gets the entries that the objective
gains, and `rule_implements_whole` reports it.

**3. `correlation::is_met`: a correlation is met exactly when signals exist that section 5 asks for.** The
function belongs in opentide, so that every product that runs correlations uses the same one. A signal is
taken once for each entity it offers to `by`. `keys` holds every way to pick one counting identifier's value
for each entity of `by`, interned, and `approach` is the place in `approaches`. Only signals of one customer
are passed in.

```rust
pub struct Signal { approach: usize, keys: Vec<u64>, time: u64 }
pub struct Correlation { approaches: usize, need: usize, ordered: bool, within: u64 }

spec fn choice(s: Seq<Signal>, r: Correlation, c: Seq<int>, k: u64) -> bool {
    &&& c.len() == r.need
    &&& forall|p: int| 0 <= p < c.len() ==>
        0 <= c[p] < s.len() && s[c[p]].approach < r.approaches && s[c[p]].keys@.contains(k)
    &&& forall|p: int, q: int| 0 <= p < q < c.len() ==> s[c[p]].approach < s[c[q]].approach
    &&& forall|p: int, q: int| 0 <= p < c.len() && 0 <= q < c.len() ==>
        s[c[p]].time <= s[c[q]].time + r.within
    &&& r.ordered ==> forall|p: int, q: int| 0 <= p < q < c.len() ==> s[c[p]].time <= s[c[q]].time
}
spec fn met(s: Seq<Signal>, r: Correlation) -> bool { exists|c: Seq<int>, k: u64| choice(s, r, c, k) }

fn is_met(s: &[Signal], r: &Correlation) -> (b: bool)
    requires 2 <= r.need <= r.approaches, r.ordered ==> r.need == r.approaches
    ensures b == met(s@, *r)
```

```rust
// Signals that arrive later, or in another order, never take away a set that meets the correlation.
proof fn arrival_changes_nothing(s: Seq<Signal>, t: Seq<Signal>, at: spec_fn(int) -> int,
                                 r: Correlation, c: Seq<int>, k: u64)
    requires choice(s, r, c, k), forall|i: int| 0 <= i < s.len() ==> 0 <= at(i) < t.len() && t[at(i)] == s[i]
    ensures choice(t, r, c.map_values(at), k)
// One approach alone is not enough.
proof fn one_approach_is_not_enough(s: Seq<Signal>, r: Correlation, a: usize)
    requires 2 <= r.need, forall|i: int| 0 <= i < s.len() ==> s[i].approach == a
    ensures !met(s, r)
```

The first lemma is why a match never splits: what joined two sets of signals is still there after any other
signal. A product that keeps a state between signals, and does not read them all again, MUST prove that its
state gives the same answer as `met` over all signals it has taken in.

Models of the three functions and all five lemmas were written and proved with the Verus release opentide
pins. Verus refused 15 versions with a planted mistake, among them "an empty `detects` stands for the scope"
and "equal times are not in order". Reading the files, resolving ids and interning are not part of the
models.

**Values in searches** need no new contract. An implementation MUST write a value with the language's escape
table in `opentide_core::escape`, for which `read(write(v)) == v` is proved, and MUST NOT scan the result
for placeholders again. A language that has no table yet brings one, with its two lemmas, before a search in
it runs.

Not to be proved, and why:

| Part | Reason |
|------|--------|
| The groups of section 4 | A wrong group costs one advisory. A property test compares them with a plain search over the links |
| The state of an approach | A short table, tested row by row. The answers under it are proved in RFC 0051 |
| Splitting an entity map | An entity has at most eight identifiers, so a test covers every case |
| Which identifiers count, and case | A short list and one comparison, tested row by row |
| A correlation written as a platform's own rule | The platform runs it. A query contract can prove such a rule against section 5 |

### 14. Affected files on acceptance

- `specs/objects/objective-2.0.md`: sections 1 to 7 and 10 to 12, `status: normative`.
  `in_production` changes together with every other use of `status` when RFC 0039 is accepted.
- `specs/objects/rule-2.0.md`: sections 8 and 9. `specs/contracts.md` and RFC 0040: the word, the kinds and
  the map.
- `specs/platforms/`: for `sentinel`, `microsoft_defender`, `splunk`, `graylog` and `elastic`, the table from
  kind and identifier to the field it is sent as.
- `specs/validation.md`: the codes of section 11.
- `lints/`: a catalogue entry and a page for each lint. `specs/linting.md` and `scripts/lint_reference.py`:
  the check `objectives`.
- `vocabularies/`: `signal.entities::2.0`, with the identifiers of each kind. `schemas/pins/`: both `2.0`
  tables. `detection.composition` and `rule.analysis.steps.searches.parameters.*` are no longer pinned.
- `specs/sharing/misp-1.0.md`: the word, and what replaces the composition text.
- `fixtures/`: the 2.0 fixtures of objectives and rules, one invalid file for each error, and a merged
  objective whose coverage has to stay the same.

## Drawbacks

- Coverage goes down on the day an objective moves. The number was wrong before, but somebody has to explain
  it.
- Authors have more to write: `detects`, `logs`, the correlation. An agent can draft them, and a person has to
  review them.
- An accepted spec changes before its first release.
- opentide has to know the identifiers of each record it ships, for `correlation_identifier`.
- Names and process numbers repeat. Two local accounts called `Administrator` are one account for a
  correlation by `Account`. `by: [Account, Host]` tells them apart.
- The alerts of a rule that lists a whole objective with several approaches count for no correlation until
  it lists its own one. All eight public rules list a whole objective.

## Alternatives

- **Threats on the approach only.** Nothing would say what an objective is about, and it could grow without
  a finding.
- **One threat for each objective.** Three of the 11 public objectives name several, with reason. Threats
  that others share cannot be merged either.
- **A maximum number of approaches.** Any number is wrong for some threat, and people would split files to
  stay below it.
- **An approach without `detects` claims the whole scope.** As on 1.x, and with the same result: see
  [section 13](#13-what-must-be-proved).
- **ATT&CK data components for `data`.** The model would depend on a list that others change.
- **Categories of our own for `data`.** Windows event 4698 and a task written straight into the registry are
  both "scheduled task creation", yet the event is not logged for the second.
- **Keep `composition` and add fields.** The correlation would have no UUID, so no rule could implement it.
- **A signal of a rule with several approaches counts for each of them.** The same alert, raised twice, would
  meet a correlation of two approaches.
- **A chain of identifiers.** One signal knows a host by name and address, a second only the name, a third
  only the address. To accept the three as one host, no single value could be grouped by, and no platform
  could write the rule. A declared lookup does the same in the open.
- **A match that ends `within` after its first signal.** A late signal would move the start, and could split
  what was already reported.
- **Risk scores on approaches.** One public objective asks for them and gives none. `at_least` covers it.
- **Entities found from column names.** 100 well-known names find 46% of the entities in Microsoft's rules,
  and get the kind right 93% of the time. That is enough to suggest and not to send.
- **Other names for an approach.** *Analytic* is what Sentinel calls its rules, *detection* is a block of rule
  2.0, and a *requirement* has no false positives.

## Unresolved questions

The 20 entity kinds with their roles, mapped once in each platform block, were open in the first draft. The
maintainer has agreed to them, so they are no longer listed.

1. **A rule that lists a whole objective.** It could claim nothing until it lists approaches. Position: keep
   the claim and the finding, because all eight public rules are written this way.
2. **More relations as links.** RFC 0049 decides the list of relations. Position: only one that says two
   threats occur in the same attack may count in section 4.
3. **How far a product follows related entities.** A search for a common address can return thousands of
   hosts. Position: the product sets the limit and says when it was reached. A key in the rule can follow
   when real use shows that one search needs another limit.
4. **The state of a correlation that a product runs by itself.** It has no rule, so it stays `ready`.
   Position: keep that until opentide can learn from the product that it runs, which the RFC for deploying to
   such a product has to say.

## References

- Issue: [specifications#312](https://github.com/opentidehq/specifications/issues/312)
- [The public library](https://github.com/opentidehq/library), read on 23 December 2026
- Microsoft: [map data fields to entities](https://learn.microsoft.com/en-us/azure/sentinel/map-data-fields-to-entities), [entity types](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference)
- [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel): Microsoft's public rules, read on 23 December 2026
- [CAM-LDS](https://zenodo.org/records/18861762): the attack data set of section 8
- Sigma: [correlation rules](https://sigmahq.io/docs/meta/correlations.html)
- [Verus](https://github.com/verus-lang/verus)
