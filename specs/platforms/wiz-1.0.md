---
spec: platform-wiz
version: "1.3"
schema_id: platform::wiz::1.0
status: normative
supersedes: null
---

# Wiz Defend (`platform::wiz::1.0`)

<Callout type="warn">
**Maturity: beta.** Accepted with [RFC 0038](../../rfcs/0038-wiz-defend-platform.md), which opentide implements from 1.7.0. Wiz publishes its API reference only to customers, and no tenant is available. Every vendor fact here comes from Wiz's public Terraform provider (`wizsec/wiz` 1.28.19776, the newest on 2026-12-25): its GraphQL documents, its generated input types and the code that fills them. Deploy sends only the request shapes that provider sends, and every point it cannot settle is resolved so that a wrong guess fails loudly rather than deploying the wrong rule ([Not verified on a tenant](#not-verified-on-a-tenant)). A tenant run removes the beta by a spec update, with no new RFC.
</Callout>

## Summary

`configurations.wiz` is one **threat detection rule** of Wiz Defend, the cloud detection and response product that Wiz built from its acquisition of Gem Security. Wiz's API calls the object a *cloud event rule*. Deploy creates, updates, disables and deletes it through Wiz's GraphQL API (`createCloudEventRule`, `updateCloudEventRule`, `deleteCloudEventRule`) and reads it back with `cloudEventRule(id)`.

A block is one of two **kinds**:

- `event`: a rule over Wiz's normalised **cloud events** (CloudTrail, Azure activity logs, GCP audit logs, Kubernetes audit logs, Okta, GitHub and the other origins Wiz ingests). It names the event names it targets and, optionally, a **filter tree** in Wiz's own filter language: the keys and operators of Wiz's `CloudEventFilters`, written verbatim. The origins a rule reads are a filter key (`origin`) like any other.
- `runtime`: a rule for the **Wiz Runtime Sensor** on a workload: conditions on the acting process or container, and on the process start, DNS, outbound connection and listening port events Wiz lets a custom rule match.

Wiz assigns every rule an id at create time. That id is kept in [deployment state](../deployment-state.md). The rule's **marker** for [pull-request staging](#pull-request-staging) is the last line of its description, `opentide: <uuid>`.

Out of 1.0, each a later spec update: tags (Wiz's provider never sends them), correlation rules (`correlationRuleParams`, whose `kqlSearch` dialect is unknown), file integrity monitoring rules, the severity of Wiz's built-in rules, Wiz security sub-categories, the `releaseStage` of a rule, and an `opaMatcher` written in Rego, whose input document and decision rule Wiz has not published. A rule is either a filter tree or a matcher, never both: the matcher replaces `filters`, so a Rego rule would take neither the filter check nor inline exclusions ([RFC 0038](../../rfcs/0038-wiz-defend-platform.md#the-evidence-on-rego)).

Shared fields are defined in [platforms](index.md#shared-platform-block).

## Requirements

Static validation (`opentide validate`) and registry load:

- `status`, `cloud_providers` and, for `kind: event`, `events` MUST be present. Each list MUST hold at least one item.
- A block MUST satisfy every [constraint](#constraints). Each violation MUST be reported with its code, at its own field path, as its own finding.
- Unknown keys at the block root and in `runtime` MUST fail as unknown keys. Inside `filters`, an unknown key fails with `wiz_filter_key`, never as a generic unknown key, because the filter language is Wiz's and its catalogue is generated.
- Legacy external-id keys (`rule_id`, `rule_id_bundle`, `rule_id::<tenant>`) MUST fail with `external_id_in_rule` ([External rule ids](index.md#external-rule-ids)).
- Every filter MUST be checked against the **filter catalogue** ([filters](#filters)), which is generated from a named version of Wiz's Terraform provider, records it, and is never written by hand.

Deploy:

- Every request MUST have a shape Wiz's Terraform provider sends: the same operation, and input fields it fills, nested as it nests them ([Requests](#requests)). A field the provider declares but never sends MUST NOT be sent.
- Wiz is state-backed. Deploy MUST follow the [deploy decisions](../deployment-state.md#deploy-decisions) of deployment state, storing the rule id under `platforms.wiz.<tenant>`. A rule with no binding is looked up by its marker before a create ([pull-request staging](#pull-request-staging)); deploy MUST NOT bind a rule by name or by any other property.
- Deploy MUST send every field it owns on every create and update. A change that would need a field cleared (a bound event rule whose block no longer has `filters`) MUST fail with `wiz_field_not_clearable` and change nothing, because Wiz's patch leaves an omitted field as it was.
- Deploy MUST NOT update or delete a rule Wiz reports as `builtin: true`, and MUST NOT adopt one.
- The project of a rule is set at create (`projectId`). Wiz cannot move a rule to another project; a tenant whose `project_id` changes MUST be treated as a new tenant (its rules are created anew and the old bindings retired), never as an update.

Maturity: **beta**. `opentide info` MUST list the platform as beta, and every `validate` and `deploy` run that touches a Wiz block MUST say so once.

## Definition

### Block fields (WizRule)

| Key | Type | Required | Default | Allowed values | Wiz property | Notes |
|-----|------|----------|---------|----------------|--------------|-------|
| `schema` | string | no | `platform::wiz::1.0` | `platform::wiz::1.0` | none | Shared |
| `enabled` | boolean | no | `true` | | none | Shared: the block is active. Not Wiz's `enabled` |
| `name` | string | no | the rule's `name` | | `name` | Length and uniqueness not known |
| `status` | string | yes | | a status of `deployment.toml` | none | Shared |
| `tenants` | list of strings | no | every tenant | tenant names | none | Shared |
| `flags` | list of strings | no | `[]` | | none | Shared |
| `contributors` | list of strings | no | `[]` | | none | Shared |
| `kind` | string | no | `event` | `event`, `runtime` | the input group used | |
| `severity` | string | no | from `response.alert_severity` | `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | `severity` | |
| `cloud_providers` | list of strings | yes | | Wiz `CloudProvider` (50 values) | `cloudProviders` | Wiz requires it on create |
| `events` | list of strings | `event`: yes | | event names of the origins | `cloudEventRuleParams.targetEventNames` | `event` only |
| `filters` | object | no | no filter | the [filter language](#filters) | `cloudEventRuleParams.filters` | `event` only. Verbatim |
| `runtime` | object | `runtime`: yes | | [runtime conditions](#runtime-conditions) | `workloadRuntimeRuleParams` | `runtime` only |
| `issues` | boolean | no | `true` | | `generateIssues` | `false` under `PREVIEW` |
| `findings` | boolean | no | `true` | | `generateFindings` | |

### Filters

`filters` is Wiz's `CloudEventFilters` input, written in YAML with Wiz's own key names, exactly as Wiz's console and its Terraform provider write them. opentide does not rename them, because the names are irregular (`actor.MFA`, `actor.IPMetaCountryCode`, `actor.IPCIDR`, `rawAuditLogRecordPath`) and a rule copied from Wiz must deploy unchanged.

- A **group** is an object of filter keys. Its keys hold together (and). A key is one name: a dotted key (`actor.MFA` written as one key) MUST be refused (`wiz_filter_key`); `actor.MFA` is the key `MFA` in the group under `actor`. `and` and `or` take a non-empty list of groups, at the top of the tree and in any group they list, never inside a filter key's group. There is no `not`.
- A filter nested more than 128 objects or lists deep MUST be refused with one finding, `wiz_filter`, so that the check's work is bounded.
- A field the provider's type requires (its Go JSON tag has no `omitempty`), such as a JSON-path leaf's `path`, MUST be present (`wiz_filter`). The catalogue records which fields are required.
- A **leaf** is an object of operators, which hold together. Each operator has its negation (`equals`/`notEquals`, `contains`/`doesNotContain`, `startsWith`/`doesNotStartWith`, `endsWith`/`doesNotEndWith`, `isInRange`/`isNotInRange`).
- The operators a leaf takes, and the shape of each value, depend on its **filter kind**:

| Kind | Operators |
|------|-----------|
| string | `equals`, `notEquals`, `startsWith`, `doesNotStartWith`, `endsWith`, `doesNotEndWith`, `contains`, `doesNotContain`, `containsAll`, `matchesRegex` (lists of strings), `isSet` (boolean) |
| boolean | `equals`, `notEquals`, `isSet` (booleans) |
| enum (`origin` and others) | `equals`, `notEquals` (lists of the enum's values) |
| IP range | `isInRange`, `isNotInRange` (lists of CIDR); no `isSet` |
| date | `before`, `after` (RFC 3339 times), `inLast`, `beforeLast` (a duration: `amount` and `unit`) |
| JSON path (`rawAuditLogRecordPath`) | `path` (a JSONPath into the provider's raw record, required), then `equals`, `notEquals` (lists of strings, numbers or booleans), `startsWith`, `doesNotStartWith`, `endsWith`, `doesNotEndWith`, `contains`, `doesNotContain`, `before`, `after`, `greaterThan`, `lessThan`, `isSet` |

Where this table and the catalogue differ, the catalogue decides.

**The catalogue** is the provider's `CloudEventFilters` type and every type it reaches: for each of its 373 filter keys (120 at the top level) the shape of its value; for each of its 66 filter kinds the operators and their shapes; and its 36 enums. It is generated from a named provider version, records it, and is read by validation and the language server. The reference copy is [catalogue.json](../../fixtures/platforms/wiz/catalogue.json).

- Keys, kinds and shapes come from the provider's generated Go types, which are exact. A Go `int` is an **integer** (a whole number from −2⁶³ to 2⁶³−1: `greaterThan` and `lessThan` of the JSON-path, int and technology filters, a duration's `amount`, `minVersion`), a Go `float64` a number: `1.5` for an integer is `wiz_filter_value`.
- An enum's values come from the provider's generated validators. The generator MUST read them exactly and MUST be checked against every list of the same values the provider ships (`CloudEventOrigin`, `CloudProvider`, `KubernetesFlavor`). An enum it cannot read exactly is left **open** (`null` in the catalogue): any string is accepted, with the warning `wiz_filter_value_open`.

Whether a string operator ignores case, and what a range test does on an event with no address, are not known ([Not verified on a tenant](#not-verified-on-a-tenant)).

### Raw record paths

A JSON-path leaf (`rawAuditLogRecordPath`) reads the provider's own record of the event, the record Wiz keeps as `rawAuditLogRecord`, through its `path`. Which JSONPath dialect Wiz reads is not known ([Not verified on a tenant](#not-verified-on-a-tenant)), and the one public example is `$.responseElements.ConsoleLogin`. A path is therefore read in three classes, so that no path a JSONPath dialect could take is refused:

- **Plain**, no finding: `$`, then any number of segments, each `.` and a name (RFC 9535's member name shorthand: a letter, `_` or a non-ASCII character, then those or digits), `[` and a non-negative decimal index without leading zeros and `]`, or `[` and a name quoted with `'` or `"` and `]`, with RFC 9535's escapes in it.
- **Broken**, the error `wiz_filter_path`: what no JSONPath dialect takes. The path is empty or only white space; a `[` is not closed or a `]` was not opened; a quoted name is not closed; a segment is an empty bracket (`$[]`, `$.a[]`); the path ends with `.` or `..`; or it holds a control character (below U+0020) outside a quoted name. Quotes open a name only inside brackets. After a `?` inside a bracket, only the balance of brackets and quotes is read, since a filter's own syntax differs between dialects. The finding names the first such place, by its character offset from 0: the unclosed `[` or quote, the stray `]`, the empty bracket's `[`, the final `.`, or the control character.
- **Unusual**, the warning `wiz_filter_path_unusual`: any other path, such as one that does not start with `$`, one with white space around it, a wildcard (`*`), a descendant segment (`..`), a filter (`?`), a slice or a union in brackets, a function, a negative index, a name with characters the shorthand does not take (`$.a-b`) or an escape RFC 9535 does not have. The finding names the first such place.

A path is never checked against what the record holds in this version: which fields a record has is the work of the samples ([Source of a path](#source-of-a-path) checks only its first name).

### Regular expressions

`matchesRegex` (filters) and `REGEXP` and `NOT_REGEXP` (runtime conditions) take regular expressions. Which dialect Wiz runs is not known. A pattern is read in three classes, in the same way:

- **Broken**, the error `wiz_filter_regex`: what every common dialect (RE2, PCRE, Java, JavaScript, .NET and Python) refuses. A `(` is not closed or a `)` was not opened, a `[` has no unescaped `]` after it (JavaScript takes `[]` as an empty class, so a class closed under either reading of a first `]` is not broken), the pattern ends with a lone `\`, or `*`, `+` or `?` stands at the start of the pattern or right after `|`. Text between `\Q` and `\E`, a class's first `]` (`[]a]`, `[^]a]`), a POSIX class inside a class (`[[:alpha:]]`) and a comment group (`(?#…)`) are read as those dialects read them. A pattern that turns on free spacing (a flag group holding `x`) gives warnings in place of these errors, because its `#` comments may hold any character.
- **Unusual**, the warning `wiz_filter_regex_unusual`: an empty pattern, which matches every value, and what RE2 does not take, should Wiz run Go's `regexp`: lookaround (`(?=`, `(?!`, `(?<=`, `(?<!`), a backreference (`\1` to `\9`, `\k<`), an atomic group (`(?>`) and a possessive quantifier (`*+`, `++`, `?+`).
- Anything else gives no finding.

### Source of a path

A raw record path means something only for the source whose record it reads. For each JSON-path leaf, its **context** is every group that holds together with it: the group it is in, each group above it, and each group of an `and` list along the way (never a sibling of an `or` list). The warning `wiz_filter_path_origin` is given at the leaf's `path` when:

- no group of the context has `origin` with `equals`: the path's meaning depends on a source the filter does not name; or
- the origins every `origin` `equals` of the context allows (when they allow none, the filter never matches, which the next section reports instead) all have a published record shape (the table below), and the path's first name, when it is written without an escape, is a top-level field of none of them.

| Origins | Record | Top-level fields | Source |
|---------|--------|------------------|--------|
| `AWS_CLOUDTRAIL`, `AWS_CLOUDTRAIL_NETWORK_ACTIVITY`, `AWS_S3_DATA_EVENTS` | CloudTrail record | `eventVersion`, `eventTime`, `userIdentity`, `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress`, `userAgent`, `errorCode`, `errorMessage`, `requestParameters`, `responseElements`, `additionalEventData`, `requestID`, `eventID`, `eventType`, `apiVersion`, `managementEvent`, `readOnly`, `resources`, `recipientAccountId`, `serviceEventDetails`, `sharedEventID`, `vpcEndpointId`, `vpcEndpointAccountId`, `eventCategory`, `addendum`, `sessionCredentialFromConsole`, `edgeDeviceDetails`, `tlsDetails`, `insightDetails` | AWS, CloudTrail record contents |
| `GCP_AUDIT_LOGS`, `GCP_GKE_AUDIT_LOGS`, `GCP_STORAGE_DATA_ACCESS_LOGS` | `LogEntry` | `logName`, `resource`, `timestamp`, `receiveTimestamp`, `severity`, `insertId`, `httpRequest`, `labels`, `operation`, `trace`, `spanId`, `traceSampled`, `sourceLocation`, `split`, `errorGroups`, `apphub`, `apphubDestination`, `apphubSource`, `protoPayload`, `textPayload`, `jsonPayload` | Google Cloud Logging API v2 |
| `OKTA_SYSTEM_LOGS` | `LogEvent` | `uuid`, `published`, `eventType`, `version`, `severity`, `legacyEventType`, `displayMessage`, `actor`, `client`, `device`, `request`, `outcome`, `target`, `transaction`, `debugContext`, `authenticationContext`, `securityContext` | Okta System Log API |
| `AWS_EKS_AUDIT_LOGS` | Kubernetes `audit.k8s.io` `Event` | `kind`, `apiVersion`, `metadata`, `timestamp`, `level`, `auditID`, `stage`, `requestURI`, `verb`, `user`, `impersonatedUser`, `sourceIPs`, `userAgent`, `objectRef`, `responseStatus`, `requestObject`, `responseObject`, `requestReceivedTimestamp`, `stageTimestamp`, `annotations` | Kubernetes audit API, v1 and v1beta1 |

The lists hold every field their sources name, and older ones, so that a field missing from them is the rare case. Every other origin, Azure's and GitHub's among them, has no row: Wiz's raw record for them may wrap the vendor's, and only a tenant shows how. The table is kept in [raw-records.json](../../fixtures/platforms/wiz/raw-records.json).

### Filters that never match

A filter that no event can match deploys and never alerts, and nothing shows it. The warning `wiz_filter_never_matches` is given at a leaf, or at the group or list that makes it so, only when no value can match **whichever way Wiz answers the points it has not published**: whether string operators ignore letter case, and what an operator other than `isSet` does on a field the event lacks. Two leaves of one key in the same context are read as one leaf whose operators all hold; two JSON-path leaves are one key only when their `path` is the same. Only a field that holds one value is checked, that is a key of the string filters (`CloudEventStringFilter`, `CommonStringFilter`), the boolean, int, float and date-time filters, or an enum filter of `equals` and `notEquals`; and for ranges, `actor.IPCIDR`. Any other kind may hold several values (string arrays, tags, application services, CI/CD policies and verdicts, technologies, the `everyIp` keys) and can satisfy two operators with two different items, and a JSON-path leaf is checked only when its path is plain and only for `isSet`, since a plain path may still reach a list. Each operator's negation holds exactly when the operator does not (`notEquals` of a list: equal to none of it). The warning is given when:

- `isSet` is `false` and the leaf has `isInRange`, `before`, `after`, `inLast` or `beforeLast`, or has `equals`, `startsWith`, `endsWith`, `contains` or `containsAll` whose values are all non-empty strings: no reading, not even one that takes an absent field as an empty string, lets an absent field match those;
- the leaf's `equals` values (the values both leaves allow, for two) are each excluded: equal, byte for byte, to a `notEquals` value, or starting, ending or containing what a `doesNotStartWith`, `doesNotEndWith` or `doesNotContain` names, byte for byte; or failing a `startsWith`, `endsWith`, `contains` or `containsAll` of the same leaf when both are compared with ASCII letters folded to lower case, which is checked only when every string compared is ASCII;
- every `startsWith` value starts with a `doesNotStartWith` value, byte for byte, and in the same way every `endsWith` value ends with a `doesNotEndWith` value, or every `contains` value contains a `doesNotContain` value;
- `greaterThan` is a number above `lessThan`'s, or `after` is a time later than `before`'s (so that it holds whether the bounds are strict or not);
- every range of `isInRange` lies inside a range of `isNotInRange`, or two `isInRange` lists of one key share no address;
- every group of an `or` list never matches.

These are the only cases, and none depends on a reading of the points above. A filter they do not report may still never match: the general lints of the MIR ([linting](../linting.md)) reach further.

### Runtime conditions

| Key | Type | Required | Wiz property | Notes |
|-----|------|----------|--------------|-------|
| `runtime.os` | string | yes | `operatingSystem` | `LINUX` or `WINDOWS`, Wiz's `WorkloadRuntimeRuleOperatingSystem` |
| `runtime.actor` | list of conditions | no | `actorConditions.conditions` | Each: `type` (`CONTAINER`, `HOST`), `process_command_lines`, `process_image_names`, `process_image_paths`, `container_names`, `kubernetes_namespaces`, `kubernetes_pod_names` |
| `runtime.exec` | list | one of the four | `eventConditions.execEventConditions` | Each: `process_command_lines`, `process_image_names`, `process_image_paths` |
| `runtime.dns` | list | one of the four | `eventConditions.dnsConditions` | Each: `dns` |
| `runtime.connect` | list | one of the four | `eventConditions.ipConnectConditions` | Each: `outbound_ip` (`operator` `EQUALS` or `NOT_EQUALS`, `ip`, `cidr_mask`), `outbound_port` |
| `runtime.listen` | list | one of the four | `eventConditions.listenEventConditions` | Each: `listening_port` |

A string condition is `{operator, value}` with `EQUALS`, `NOT_EQUALS`, `CONTAINS`, `STARTS_WITH`, `ENDS_WITH`, `REGEXP` or `NOT_REGEXP`; a port is `{operator, value}` with `EQUALS`, `NOT_EQUALS`, `LESS_THAN`, `LESS_THAN_EQUALS`, `GREATER_THAN` or `GREATER_THAN_EQUALS`. These keys are snake_case because the block owns this small structure, unlike `filters`.

### Constraints

| Code | Trigger |
|------|---------|
| `wiz_kind` | `kind` outside `event`, `runtime` |
| `wiz_severity` | `severity` outside the five |
| `wiz_cloud_providers` | `cloud_providers` missing or empty; a value outside `CloudProvider` |
| `wiz_events` | `kind: event` without an event name |
| `wiz_kind_field` | a key of the other kind (`runtime` on an event rule; `events` or `filters` on a runtime rule) |
| `wiz_runtime_event` | a runtime rule with none of `exec`, `dns`, `connect`, `listen` |
| `wiz_filter` | an empty group, leaf, `and` or `or` |
| `wiz_filter_key` | a key that is neither a filter key nor a group at that place; the finding names the nearest key (`mfa` for `MFA`) |
| `wiz_filter_operator` | an operator the key's filter kind does not take |
| `wiz_filter_value` | a value of the wrong shape, an empty list, a value outside a closed enum, a time that is not RFC 3339 |
| `wiz_filter_path` | a [raw record path](#raw-record-paths) no JSONPath dialect takes |
| `wiz_filter_regex` | a [regular expression](#regular-expressions) no common dialect takes |
| `wiz_matcher_unsupported` | a `matcher` key (Wiz's `opaMatcher`, Rego). It is refused by its own code rather than as an unknown key, so that the name cannot be given another meaning before Wiz's Rego contract is known |

Warnings, which never refuse a rule: `wiz_filter_value_open`, the value of an open enum, which no catalogue can check; `wiz_filter_path_unusual` and `wiz_filter_regex_unusual`, a path or pattern Wiz may not take; `wiz_filter_path_origin`, a [path whose source](#source-of-a-path) the filter does not name, or does not have; `wiz_filter_never_matches`, a [filter that never matches](#filters-that-never-match).

## Verification

A wrong lookup creates a second copy of a rule or adopts someone else's; a wrong negation drops alerts; a wrong filter check lets a rule through that Wiz then refuses, or refuses one Wiz takes. None of these shows in a test that does not think of it, and no tenant is there to show it. opentide's implementation of this platform MUST therefore be proved in [Verus](https://github.com/verus-lang/verus), with the same rules as [the MIR's](../mir.md#in-full): every executable function of the module that decides, with no `assume`, `admit`, `external_body` or `unsafe`, every function ends and none panics, and code whose proof is not done does not merge. The transport (HTTP, the token, reading and writing JSON) is outside it and holds no decision.

| # | Function | Guarantee |
|---|----------|-----------|
| V1 | `has_marker` | Is true exactly when the description's last line that is not blank, without its trailing white space, equals `opentide: <uuid>`. Lines end at a line feed; white space is Unicode's `White_Space` property |
| V2 | `decide` | Over a listing: **fails** unless every page but the last said `hasNextPage` and the last did not, and no id appears twice; else **creates** when no rule is a candidate, **adopts** the one candidate, or reports **duplicate**. A candidate is a rule that is not `builtin`, not deleted and has the marker. So it never adopts a built-in or deleted rule and never creates from a listing that may be incomplete |
| V3 | `exclude` | For every event and whichever way Wiz answers a range test on an event with no address, the compiled filter keeps an event exactly when the rule's filter keeps it and no entry matches it |
| V4 | `check_filter` | Accepts a filter exactly when it is valid against the catalogue: every key is a field of its group or kind, every value has its shape, every value of a closed enum is listed, and no group, leaf or list is empty |
| V5 | `body` | Every request it builds has only the fields of [Requests](#requests), each the value its derivation gives |
| V6 | `drift` | Reports a field exactly when the value read back differs from the one `body` sends |
| V7 | `read_path` | Classifies a path exactly as [Raw record paths](#raw-record-paths) does, names the first broken or unusual place, and splits the path into tokens that cover it in order, with no gap or overlap |
| V8 | `read_regex` | The same for [Regular expressions](#regular-expressions) |
| V9 | `path_origin` | Warns exactly in the two cases of [Source of a path](#source-of-a-path) |
| V10 | `never_matches` | Warns only when no value matches under any reading of letter case and of absent fields (sound; it need not find every such filter), and in each case of [Filters that never match](#filters-that-never-match) |

```rust
fn decide(nodes: &Vec<Node>, has_next: &Vec<bool>) -> (r: Outcome)
    ensures same(r, intended(nodes@, has_next@));

fn check(tree: &Vec<N>, catalogue: &Catalogue, i: usize, t: Ty) -> (r: bool)
    ensures r == valid(tree@, *catalogue, i as int, t);
```

The definitions (`intended`, `valid`, `excluded`) are Verus `spec` functions that quote the sentences of this spec they write down; where they differ, this text wins. CI MUST check on a schedule that a changed operator in the proved code makes a proof fail.

**Trusted:** the tools (Verus, its solver, the Rust compiler and Verus's specifications of the standard library); that the catalogue is what Wiz's provider declares, which its census against the provider's own lists tests; and that Wiz does what its provider's code implies, which only a tenant can show.

## Relationships

### Requests

Every call is `POST https://api.<data_center>.app.wiz.io/graphql` with a bearer token from Wiz's OAuth client-credentials flow (audience `wiz-api`). The documents are the provider's own; the inputs hold exactly these fields.

| Call | GraphQL | Input |
|------|---------|-------|
| create | `createCloudEventRule` | `name`, `description`, `severity`, `enabled`, `generateIssues`, `generateFindings`, `cloudProviders`, then for an event rule `cloudEventRuleParams` (`cloudProviders`, `targetEventNames`, `filters`) or for a runtime rule `workloadRuntimeRuleParams.workloadRuntimeRuleEngineParamsInput`, then `projectId` from the tenant ([golden](../../fixtures/platforms/wiz/rule-wiz-event-1.0.create.api.json)) |
| read | `cloudEventRule(id)` | the provider's selection ([golden](../../fixtures/platforms/wiz/rule-wiz-event-1.0.read.api.json)) |
| update | `updateCloudEventRule` | `{id, patch}`, the patch holding the create's fields but `projectId` |
| disable | `updateCloudEventRule` | `{id, patch: {enabled: false}}` |
| delete | `deleteCloudEventRule` | `{id}` |
| list | `cloudEventRules(first, after)` | 100 a page, no filter; `id`, `builtin`, `deletedAt`, `description` ([golden](../../fixtures/platforms/wiz/rule-wiz-event-1.0.lookup.api.json)) |

Derived fields: `name` from the block, else the rule; `description` is the rule's `description`, trimmed, then a blank line and the marker line; `severity` from the block, else `response.alert_severity` in upper case. `cloudProviders` is sent at the top level and in `cloudEventRuleParams`, as the provider does.

### Deploy

| Strategy | No binding | Binding |
|----------|------------|---------|
| `INERT` | nothing | nothing |
| `PREVIEW` | lookup; create with `generateIssues: false` | read; on drift, update with the preview body |
| `RELEASE`, `UNIVERSAL` | lookup; create; the id is recorded | read; on drift, update; else `rule_unchanged` |
| `DISABLEMENT` | lookup; none found: `external_id_missing` (warning) | read; disable unless `enabled: false` |
| `DELETION` | lookup; none found: `external_id_missing` (warning) | read; delete; the binding removed |

A read answering no rule, or a rule with `deletedAt` set, is treated as no binding and goes through the lookup before a create (`wiz_rule_recreated`). A GraphQL `errors` member on any answer fails the rule with `wiz_request_failed` and Wiz's message; an `UNAUTHENTICATED` or `FORBIDDEN` error code stops the tenant (`wiz_tenant_unauthorized`). A create with no answer is `wiz_create_unconfirmed` and is settled by a new lookup, never resent. Rate limits (`429`) are waited out under the shared retry policy. Drift compares every field deploy owns, the marker line included.

### Pull-request staging

A pull or merge request deploys to a staging tenant like any run, and a rule it created is never created a second time ([deployment state](../deployment-state.md#pull-request-staging)).

**The marker.** The last line of the description, `opentide: <uuid>`, the rule's lower-case `metadata.uuid`, written on every create and update and compared by drift. Wiz's tags would serve too, but the provider never sends them, so the beta does not rely on them.

**The listing.** One full listing of the tenant per run, `cloudEventRules(first: 100, after)` paged by `pageInfo.endCursor`, at most 1000 pages (past that, the listing fails), serves every rule of the run that has no binding; the match is made in opentide, never by a server-side search. The decision is V2's:

| Listing | Result | Code |
|---------|--------|------|
| complete, no candidate | the create proceeds | none |
| complete, one candidate | adopted: the id is recorded as a create's would be | `wiz_rule_adopted` (log record at WARNING) |
| complete, several candidates | the rule fails, naming every id | `wiz_rule_duplicated` |
| a page failed, the pages do not end, or an id appears twice | the rule fails and is never created | `wiz_rule_lookup_failed` |

A rule bound to another uuid in a shard or an inflight record is not a candidate either.

**The inflight id record.** A pull-request run records the id of a rule it created or adopted in `.opentide/inflight/deployment/<uuid>.json` under `platforms.wiz.<tenant>`, with the change that holds it under `changes.wiz.<tenant>`.

**Retiring a closed pull request.** `opentide deploy retire-staging` deletes, with `deleteCloudEventRule`, a binding no open or merged change holds any more, after the ownership check (no shard and no other record binds the id) and a read that finds the marker on the rule.

A staging tenant is a Wiz project: `project_id` on a `PREVIEW` tenant puts every pull-request rule there, and `generateIssues: false` keeps them from raising issues.

### Drift read-back

The read-back is `cloudEventRule(id)`, the provider's own read ([golden](../../fixtures/platforms/wiz/rule-wiz-event-1.0.read.api.json)). A `null` rule, or one with `deletedAt` set, is `missing`. The comparison (V6) covers the fields deploy owns: `name`, `description` with its marker line, `severity`, `enabled`, `generateIssues`, `generateFindings`, `cloudProviders`, and `params` for the rule's kind (`targetEventNames` and `filters` of an event rule, the engine params of a runtime rule). Everything else on the rule is the tenant's.

### Exclusions

Mode **inline** ([exclusions](../exclusions.md#modes-per-platform)): an entry is compiled into the rule's own filter tree, never into a Wiz ignore rule (a separate object that acts on issues, not on detections). In 1.0 the one form is `cidr` on `actor.IP`, compiled as V3 proves:

```json
{"and": [<filters>, {"or": [{"actor": {"IP": {"isSet": false}}}, {"actor": {"IPCIDR": {"isNotInRange": ["10.0.0.0/8"]}}}]}]}
```

An entry whose conditions are several `cidr` conditions, which must all hold, adds one `or`: the guard, then one `isNotInRange` leaf per condition. A rule with no entry keeps its filters as they are, and a rule with entries but no filters gets the `and` of the entries' `or`s alone. The guard keeps an event that has no address whatever Wiz answers for a range test on it; without it, an answer of false would drop every such event. Every other operator, and `cidr` on a field that holds several addresses (`everyIpCIDR`), is `exclusion_operator_unsupported`; a runtime rule's exclusions are `exclusion_unsupported`.

### Query validation

| Check | What it does |
|-------|--------------|
| `opentide validate` | the constraints and the filter catalogue, offline |
| `opentide validate query --live` | `supported: false`: Wiz has a rule test (`CloudEventRuleJSONTest`) but its provider never runs one |
| `opentide query`, `opentide backtest` | not offered in 1.0 |

### Tenant setup

| `tenants.setup` key | Required | Meaning |
|---------------------|----------|---------|
| `data_center` | yes, unless `api_url` | Wiz's data centre (`us17`, `eu1`, …); calls go to `https://api.<data_center>.app.wiz.io/graphql` |
| `api_url` | no | An HTTPS GraphQL URL replacing it (Wiz for Government: `app.wiz.us`) |
| `auth_url` | no | The token URL; default `https://auth.app.wiz.io/oauth/token` |
| `client_id`, `client_secret` | yes | `$ENV` references of a Wiz service account |
| `project_id` | no | The project new rules are created in |

The service account needs `read:cloud_event_rules` and `write:cloud_event_rules` (or `create:`, `update:` and `delete:`).

### Not verified on a tenant

Each point, and why a wrong guess fails loudly:

| Point | Position | If it is wrong |
|-------|----------|----------------|
| Wiz takes `cloudProviders` at the top level and in `cloudEventRuleParams` together | sent as the provider sends them | the create fails: `wiz_request_failed` |
| A patch leaves an omitted field as it was | every owned field is sent; clearing one is refused (`wiz_field_not_clearable`) | nothing is sent that depends on it |
| The listing selects `deletedAt` | asked; a deleted rule is no candidate | the listing fails: `wiz_rule_lookup_failed`, no create |
| The listing holds every rule the account can see | complete pages are required, and the marker is matched in opentide | a rule it cannot see is created again, and the next run fails with `wiz_rule_duplicated` |
| String operators and case | not used by exclusions | no exclusion depends on it |
| Rule names: uniqueness and length | not checked | the create fails: `wiz_request_failed` |
| Enums the generator leaves open | warning `wiz_filter_value_open` | Wiz refuses the value: `wiz_request_failed` |
| Wiz's JSONPath and regular expression dialects | only what no dialect takes is refused; what Wiz may not take warns | Wiz refuses the rule: `wiz_request_failed` |
| A raw record is the vendor's record, as published | the first name of a path is checked against the published fields, as a warning | a warning that is wrong, never a refusal |
| The rule test, the event search, Rego | not offered | none |

## Defaults & overrides

`kind` is `event`, `issues` and `findings` are `true`, `severity` comes from the rule. The tenant's `project_id` applies to every rule created on it.

## Examples

The complete event block is [rule-wiz-event-1.0.yaml](../../fixtures/platforms/wiz/rule-wiz-event-1.0.yaml), the smallest is [rule-wiz-minimal-1.0.yaml](../../fixtures/platforms/wiz/rule-wiz-minimal-1.0.yaml), a runtime rule is [rule-wiz-runtime-1.0.yaml](../../fixtures/platforms/wiz/rule-wiz-runtime-1.0.yaml), and each constraint has a failing fixture in [fixtures/platforms/wiz/invalid/](../../fixtures/platforms/wiz/invalid/). The requests are the `*.api.json` goldens beside them; `scripts/wiz_platform.py` derives each from its fixture and [the tenant](../../fixtures/platforms/wiz/tenant.toml), and holds the reference `decide`, `has_marker`, `exclude` and filter check.

## History

| Version | Date | Change |
|---------|------|--------|
| 1.3 | 2026-12-25 | Checks of what a filter says, from public sources and with no field changes: [raw record paths](#raw-record-paths) and [regular expressions](#regular-expressions) are read, refusing only what no dialect takes (`wiz_filter_path`, `wiz_filter_regex`) and warning on what Wiz may not take; a path is checked against [its source](#source-of-a-path); [filters that never match](#filters-that-never-match) warn; a Go `int` is an integer. V7 to V10 prove them. |
| 1.2 | 2026-12-25 | Clarification, no field changes: a rule takes either `filters` or Wiz's `opaMatcher`, never both (the provider says so of each); the evidence on Rego is in RFC 0038. |
| 1.1 | 2026-12-25 | Corrections found by the build (opentide#5199): a dotted key is refused, `and` and `or` nest in the groups they list, a filter deeper than 128 is refused, a field the provider requires must be present, date filters take `inLast` and `beforeLast` (the catalogue decides over the kind table), a JSON-path leaf requires `path`, an entry with several conditions adds one leaf per condition, no entry leaves the filters alone, and the marker's lines and white space are defined. The reference `scripts/wiz_platform.py` follows. No field changes. |
| 1.0 | 2026-12-25 | Accepted as a beta ([RFC 0038](../../rfcs/0038-wiz-defend-platform.md)): normative, with the drift read-back and a listing cap of 1000 pages. |
| 1.0 | 2026-12-25 | Draft, beta. Stress-tested against the provider's code: requests in its shapes (`cloudEventRuleParams`), the marker moved from a tag to the description, `origins` and `tags` removed (`origin` is a filter key), a typed filter catalogue, the guarded `cidr` exclusion, the Verification section ([RFC 0038](../../rfcs/0038-wiz-defend-platform.md)) |
| 1.0 | 2026-12-24 | Draft, from [RFC 0038](../../rfcs/0038-wiz-defend-platform.md) |
