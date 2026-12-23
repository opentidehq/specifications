# RFC 0048: Linting: levels, groups, team settings, and lints that find rules that cannot fire

- **RFC:** 0048
- **Title:** Linting: levels, groups, team settings, and lints that find rules that cannot fire
- **Author:** Behemoth
- **Status:** draft
- **Created:** 2026-12-24
- **Related:** [RFC 0040](0040-query-contracts.md) (section 12: lints that need no contract), [RFC 0044](0044-evasion-lints.md) (evasion lints), [RFC 0045](0045-detection-mir.md) (the MIR), RFC 0046 (rule tests)

## Summary

opentide gets one design for all of its lints: five levels, eight groups, conditions in `lint.toml`, a comment that accepts one finding with a reason, and a documentation page per lint. The lists of lints become data.

On top of it come 17 lints that public rules show a need for. The most useful ones find rules that deploy without an error and can never alert.

The normative text is [specs/linting.md](../specs/linting.md). The companion page, with more examples from public rules, is [What else could opentide lint?](https://claude.ai/artifact/T6RjHzBwS5gw9PptBAzwyr).

## Motivation

**Broken rules look healthy.** Of 2,567 rules in Microsoft's public Sentinel repository, seven can never alert. "Cisco Duo, New access device" compares each device with a list built from the same logs, so no device is ever new. Another joins today's tokens with a history its schedule never lets it read. Both validate, deploy and run every day.

**Today's lints drown that out.** opentide 1.4.1 warns on 1,663 of those rules. One code, `kql_unknown_table`, causes nearly all of it: without it, 215 rules get a warning. The test had no `visibility.toml`, as a new user has none.

**A team cannot say what it wants.** `lint.toml` sets a level per code for the whole workspace. It cannot say "critical rules in production must have tests", or "drafts are left alone", or "this finding was looked at, and here is why it stays". A generated pipeline runs `lint --strict`, so a lint either blocks the pull request or is hidden from it.

**The documentation does not explain lints.** All 774 codes share one generated page of 811 KB, most without a real example.

Four proposals add lints at once: this one, RFC 0040, RFC 0044 and RFC 0046. Without one design each would bring its own levels and settings.

## Detailed design

### 1. Affected specs

| Spec | Change |
|---|---|
| [specs/linting.md](../specs/linting.md) (new, draft) | Levels, groups, the file, conditions, allow comments, pages |
| [lints/](../lints) (new) | The catalogue of 90 lints and 17 pages |
| `specs/configuration.md` | On acceptance: `lint.toml` in the table of files |
| `specs/validation.md` | On acceptance: the `lint_*` codes, and a pointer for the platform advisories |

### 2. What changes for a team

| You want | You write |
|---|---|
| Severe rules in production have tests, with no way around it | `conditions = { severity = ["High", "Critical"], status = ["PRODUCTION"] }`, `codes = { rule_tests_missing = "error" }`, `allow = false` |
| Drafts are left alone | `conditions = { status = ["DEVELOPMENT"] }`, `codes = { performance = "off", tests = "off" }` |
| Imported rules do not block new work | `conditions = { paths = ["objects/rules/imported-*.yaml"] }`, each group at `"info"` |
| One costly platform gets a closer look | `conditions = { platforms = ["splunk"] }`, `codes = { performance = "warning" }` |
| Rules that count or join are tested | `conditions = { uses = ["threshold", "join", "sequence"] }`, `codes = { rule_tests_missing = "error" }` |
| Rules behind a top objective are held to more | `conditions = { objective_priority = ["Critical"] }`, `codes = { evasion = "warning" }` |

Four decisions carry the design:

- **`advisory` sits between `warning` and `info`.** It is shown as clearly as a warning and never fails a pipeline. A rule without tests starts there: strongly asked for, and enforced only by a team that says so.
- **`conditions` is the table `backtest.toml` and `[[modifiers]]` already have,** with the same keys and the same top-to-bottom order. Whoever knows one file knows the other.
- **A reason is required to accept a finding.** The comment sits in the rule, next to what it excuses, and is not part of the query. When the finding goes away, opentide says the comment can go too.
- **`allow = false` makes a setting mandatory.** Without it, a comment would undo any enforcement.

### 3. First, the noise

`kql_unknown_table` and `kql_table_not_declared` are judged once per workspace: one finding per table, with the rules that read it and one fix, to declare it. An unknown table is `info` while the workspace has no `visibility.toml`, since opentide cannot know a custom table or a parser from a solution. With one, it is a `warning`. RFC 0051 ([#340](https://github.com/opentidehq/specifications/pull/340), draft) turns that file into a folder. Once it is accepted, "no `visibility.toml`" means that neither the file nor the folder exists.

### 4. The lints

The pages in [lints/pages/](../lints/pages) define each: why, how it is found, the fix, when to ignore it, examples and evidence.

| Reliability | Level | Finds | On public rules |
|---|---|---|---|
| [`baseline_includes_row`](../lints/pages/baseline_includes_row.toml) | `warning` | The set of known values already holds the event it is compared with. | Sentinel: 7 of 2,567, read 7, real 7 |
| [`query_dead_branch`](../lints/pages/query_dead_branch.toml) | `warning` | A branch, list value or search never changes the result. | Sentinel: not counted, read 1, real 1 |
| [`schedule_gap`](../lints/pages/schedule_gap.toml) | `warning` | The look-back is shorter than the interval plus the query's window and the arrival delay, so events between runs are missed. | Elastic: 26 of 193, read 26, real 26. Sentinel: 1,039 of 2,567, not read |
| [`test_always_true`](../lints/pages/test_always_true.toml) | `warning` | A test holds for every event that has the field. | Sigma: 1 of 3,779, read 1, real 1 |
| [`window_past_lookback`](../lints/pages/window_past_lookback.toml) | `warning` | The query asks for more time than the rule's schedule lets it read. | Sentinel: 39 of 2,567, read 39, real 39 |
| [`join_drops_rows`](../lints/pages/join_drops_rows.toml) | `info` | A join keeps one left row per key, and the left side can hold several. | Sentinel: 71 of 2,567, read 20, real 8 |
| [`name_unused`](../lints/pages/name_unused.toml) | `info` | The query defines a name that nothing reads. | Sentinel: 32 of 2,567, read 20, real 20 |

| Performance | Level | Finds | On public rules |
|---|---|---|---|
| [`filter_late`](../lints/pages/filter_late.toml) | `advisory` | A filter comes after work it could have reduced. | Sentinel: 42 of 2,567. Splunk: 345 of 2,261, not read |
| [`query_slow_measured`](../lints/pages/query_slow_measured.toml) | `advisory` | The platform measured a run longer than the budget. | Not measured |
| [`result_recomputed`](../lints/pages/result_recomputed.toml) | `advisory` | The same part of the query is computed more than once. | Sentinel: 196 of 2,567, read 20, real 16 |
| [`case_folded_compare`](../lints/pages/case_folded_compare.toml) | `info` | A column is lower-cased only to compare it. | Sentinel: 26 of 2,567, read 20, real 20 |

| Noise | Level | Finds | On public rules |
|---|---|---|---|
| [`indicators_undated`](../lints/pages/indicators_undated.toml) | `info` | Hashes or addresses are written into the query with no review date. | Sentinel: 6 of 2,567, read 7, real 6 |
| [`value_covered`](../lints/pages/value_covered.toml) | `info` | A value in a list is already matched by another. | Sigma: 97 of 3,779, read 20, real 20 |

| Triage | Level | Finds | On public rules |
|---|---|---|---|
| [`entities_missing`](../lints/pages/entities_missing.toml) | `advisory` | The alert names no user, host or address. | Sentinel: 234 of 2,567 |
| [`false_positives_empty`](../lints/pages/false_positives_empty.toml) | `info` | The rule says nothing about its false alarms. | Sigma: 1,953 of 3,779. Elastic: 1,259 of 2,349 |

| Hygiene | Level | Finds | On public rules |
|---|---|---|---|
| [`query_copied`](../lints/pages/query_copied.toml) | `warning` | Two rules on one platform run the same query. | Sentinel and Splunk: 33 of 4,828, read 33, real 33 |
| [`technique_removed`](../lints/pages/technique_removed.toml) | `advisory` | The rule names an ATT&CK technique that has been removed. | Sentinel: 134 of 2,214. Splunk: 157 of 2,238 |

"Read" counts the findings that were read, and "real" those worth acting on. The counts come from text searches over public rules in December 2026: 2,567 Sentinel, 2,261 Splunk, 2,349 Elastic and 3,779 Sigma. Claude judged the samples from the rule text alone, and nothing ran on a tenant. Built on the MIR, the numbers will move, so each lint MUST be measured again on the same corpora before it ships, and starts at `info` if it misses the bar.

**How they fit the lints that exist:**

- `schedule_gap` (RFC 0040) covers a window, a sequence and late logs in one number. It replaces Elastic's `eql_maxspan_lookback`, `eql_maxspan_window` and `lookback_zero`, and Splunk's `splunk_coverage_gap` and `splunk_latest_now`. Late logs count only for a source that declares its delay.
- `baseline_includes_row` (RFC 0040) also covers a set of known values, not only a mean and deviation.
- `window_past_lookback` is about time a query asks for and never gets. RFC 0040's `time_never_read` is about hours that no run asks for.
- `query_never_matches` is an `error`, as RFC 0044 proposes.
- `filter_late` replaces `kql_where_not_first`, and `entities_missing` replaces `microsoft_defender_no_entities`. Both become `advisory`, because the rule works.

**Built once.** Eleven of the 17 read only the MIR, so they work for a language as soon as it lowers. Five read the rule file or the syntax tree and need no MIR: `technique_removed`, `query_copied`, `entities_missing`, `false_positives_empty` and `name_unused`. `query_slow_measured` reads what a tenant reports.

### 5. What is left out

| Idea | Why not |
|---|---|
| `has` for `contains` in KQL | 112 rules. Only 9 of 20 could change without changing the result. |
| A leading wildcard in SPL | 905 of 2,261 rules. The search is usually narrowed by something else, which `spl_wildcard` already checks. |
| SPL's `sort` limit of 10,000 rows | 28 rules. In the 12 read, the rows are grouped or few. |
| A sort at the end of a query | 111 rules. Wasted work that nobody would notice. |
| A tactic that does not fit its technique | 177 rules, 162 of them only because ATT&CK split a tactic. |
| Title wording | Taste. A team can set a filename pattern. |

### 6. What Verus proves

Settings decide what blocks a release, and a lint's message is acted on by agents that do not doubt it. Both are proved, in [Verus](https://github.com/verus-lang/verus), from the first commit. They go in the crate `opentide-lint` of RFC 0044, section 6, under the rules of RFC 0040, section 16: no `assume`, no `external_body`, every function ends and never panics.

The settings and the arithmetic need no MIR, so they are built and proved first. `opentide-workspace` parses the TOML and the YAML and hands over plain values. It is tested, not proved.

| Function | Guarantee |
|---|---|
| `resolve` | The level is the one [Which level applies](../specs/linting.md#which-level-applies) gives, for every file and finding |
| `applies` | An entry applies when one block, or the finding's own block, meets every key |
| `fails` | A run fails exactly when it is `--strict` and holds an `error` or a `warning`. An `advisory` never fails one |
| `split` | Every finding is either reported or allowed. An allowed one has a comment with its code, its line and a reason |
| `merge_overrides` | Names stay unique, an entry keeps its place, and no entry of an earlier layer is lost |
| `schedule_gap` | No finding: every span of events is seen whole by some run. A finding: two events exist that no run sees together |
| `covered`, `always_true` | A value reported as covered never changes the test. A test reported as always true is true of every text |
| `baseline_includes_row`, `window_past_lookback` | Section 6.2 |
| `result_recomputed`, `filter_late`, `query_copied` | The change the message suggests gives the same rows, by the meaning of the MIR |

#### 6.1 Settings, comments and the schedule

These contracts are to be implemented as they stand:

```rust
/// One table of lint.toml, as it bears on one finding. `matches` is the answer of `applies`.
pub struct Entry { pub matches: bool, pub code: Option<Level>, pub group: Option<Level>, pub allow: Option<bool> }

pub open spec fn names(e: Entry) -> bool { e.matches && (e.code.is_some() || e.group.is_some()) }
pub open spec fn says(e: Entry) -> Level { if e.code.is_some() { e.code.unwrap() } else { e.group.unwrap() } }

/// The last entry that names the lint decides.
pub open spec fn decided(base: Level, es: Seq<Entry>) -> Level decreases es.len() {
    if es.len() == 0 { base } else if names(es.last()) { says(es.last()) } else { decided(base, es.drop_last()) }
}

pub fn resolve(base: Level, es: &Vec<Entry>) -> (r: Level)
    ensures r == decided(base, es@);

pub open spec fn failing(l: Level, strict: bool) -> bool { strict && (l == Level::Error || l == Level::Warning) }

pub fn fails(ls: &Vec<Level>, strict: bool) -> (r: bool)
    ensures r == exists|i: int| 0 <= i < ls.len() && failing(ls[i], strict);

pub open spec fn covers(c: Comment, f: Finding) -> bool {
    f.allow && c.reason_len > 0 && c.code == f.code && c.first <= f.line <= c.last
}

/// For each finding, the comment that allows it, or None when it is reported.
pub fn split(fs: &Vec<Finding>, cs: &Vec<Comment>) -> (r: Vec<Option<usize>>)
    ensures
        r.len() == fs.len(),
        forall|i: int| 0 <= i < fs.len() ==> (r[i].is_some() <==> exists|k: int| 0 <= k < cs.len() && covers(cs[k], fs[i])),
        forall|i: int| 0 <= i < fs.len() && r[i].is_some() ==> r[i].unwrap() < cs.len() && covers(cs[r[i].unwrap() as int], fs[i]);
```

`[codes]` and a check's `severity` are entries too, whose `matches` is true, so one function decides every level. `applies` and `merge_overrides`:

```rust
/// `block` is None for a finding on the whole object. Keys the object lacks are empty lists.
pub fn applies(want: &Conditions, o: &Object, block: Option<usize>) -> (r: bool)
    requires block.is_some() ==> block.unwrap() < o.blocks.len(),
    ensures r == exists|b: int| candidate(*o, block, b) && forall|k: Key| want.sets(k) ==> meets(want.of(k), o.of(b, k));

pub fn merge_overrides(old: &Vec<Override>, new: &Vec<Override>) -> (r: Vec<Override>)
    requires distinct_names(old@), distinct_names(new@),
    ensures
        distinct_names(r@), r.len() >= old.len(),
        forall|i: int| 0 <= i < old.len() ==> r[i] == replaced(old[i], new@),
        forall|i: int| old.len() <= i < r.len() ==> new@.contains(r[i]) && !name_in(old@, r[i].name),
        forall|j: int| 0 <= j < new.len() ==> r@.contains(new[j]);
```

An object with no block has one candidate, the object itself. Path patterns are matched by a function with its own contract, which states `**`, `*` and `?` as a recursive spec over path segments.

The schedule, in the MIR's smallest unit of time:

```rust
/// Runs at k * every, each reading [k*every - delay - lookback, k*every - delay), of events that arrived by then.
pub open spec fn seen(every: int, lookback: int, delay: int, arrival: int, from: int, to: int) -> bool {
    exists|k: int| k * every - delay - lookback <= from && to < k * every - delay && to + arrival <= k * every
}
pub open spec fn enough(every: int, lookback: int, delay: int, span: int, arrival: int) -> bool {
    lookback + delay + 1 >= every + span + (if arrival > delay { arrival } else { delay + 1 })
}
pub fn schedule_gap(every: u32, lookback: u32, delay: u32, span: u32, arrival: u32) -> (gap: bool)
    ensures gap == !enough(every as int, lookback as int, delay as int, span as int, arrival as int);

proof fn no_gap_no_miss(every: int, lookback: int, delay: int, span: int, arrival: int, from: int, to: int)
    requires every > 0, delay >= 0, arrival >= 0, from <= to <= from + span, enough(every, lookback, delay, span, arrival),
    ensures seen(every, lookback, delay, arrival, from, to);
proof fn gap_misses(every: int, lookback: int, delay: int, span: int, arrival: int) -> (w: (int, int))
    requires every > 0, delay >= 0, arrival >= 0, span >= 0, lookback >= 0, !enough(every, lookback, delay, span, arrival),
    ensures w.0 <= w.1 <= w.0 + span, !seen(every, lookback, delay, arrival, w.0, w.1);
```

`arrival` is the longest delay that a person declared for the source. A delay that opentide measures itself, such as RFC 0047's nightly one, MUST NOT feed this lint: a number that changes each night would fail pull requests nobody touched. The shipped function takes the MIR's durations and answers "no finding" when a sum would overflow. A schedule with hours, `reruns` or `snap` is outside this theorem, and the lint says nothing on it.

**Tried.** `resolve`, `fails`, `split`, `schedule_gap` with both of its theorems, and the two theorems on contained text were written and verified on opentide's pinned Verus, together with two of RFC 0044's: 28 verified, no error, 218 lines, with no `assume`. Ten planted mistakes in the settings, the comments and the schedule were all refused, among them the first entry winning instead of the last, a group beating its code, `advisory` failing a strict run, a comment without a reason, and a schedule that is one tick short. The first version of the schedule contract was itself one tick too strict, and Verus showed it.

`applies`, `merge_overrides` and everything in 6.2 have not been tried.

#### 6.2 The lints on the MIR

They use the reference semantics of the MIR (`opentide-semantics`), where `rows(p, tr, r)` is the table of plan `p` on trace `tr` in run `r`:

```rust
/// Reported only when no row can pass the test, because its own value is in the set it is compared with.
pub fn baseline_includes_row(m: &Module) -> (r: Vec<Place>)
    ensures forall|i: int, tr: Trace, run: Run| 0 <= i < r.len() && !depends_on_limit(*m, r[i])
        ==> rows(filter_at(*m, r[i]), tr, run).len() == 0;

/// Reported only when part of the range a source is filtered to lies before every run's start.
pub fn window_past_lookback(m: &Module) -> (r: Vec<Place>)
    ensures forall|i: int, run: Run| 0 <= i < r.len() ==> asked_from(*m, r[i], run) < run.start;

/// `once` on the plan, or the filter moved below its input, changes no row.
pub proof fn stored_once(m: Module, plan: Name)
    requires recomputed(m, plan), engine_free(m, plan),
    ensures forall|tr: Trace, run: Run| rows(main(m), tr, run) == rows(main(with_once(m, plan)), tr, run);
pub proof fn moved_down(m: Module, f: Place)
    requires movable(m, f),
    ensures forall|tr: Trace, run: Run| same_rows(rows(main(m), tr, run), rows(main(moved(m, f)), tr, run));

/// Equal after lowering means equal alerts, on every trace.
pub fn same_query(a: &Module, b: &Module) -> (r: bool)
    ensures r ==> forall|tr: Trace, run: Run| rows(main(*a), tr, run) == rows(main(*b), tr, run);
```

- `depends_on_limit` marks a set with a `max`, such as the first 200 values. The finding is then reported at `info`, and its message names the limit.
- `engine_free` holds when the plan has no box, no open value and nothing the engine picks. Where it does not hold, two reads may differ on purpose, so the lint reports nothing.
- `movable` holds when the filter reads only columns its input's input already had and the node between them neither counts nor limits rows across the filter's cut.
- `join_drops_rows`, `case_folded_compare` and `query_dead_branch` get theorems of the same form: a second left row with one key exists on some trace, the two comparisons agree on every ASCII text, and dropping the branch changes no row. `query_dead_branch` uses the filter question that RFC 0044 has already tried.

**Not proved,** and why: whether a finding is useful (samples, section 4), the lookups in ATT&CK and the rule file (tests), the time a platform reports, the words of a message, and `name_unused`, which reads a syntax tree and claims nothing about rows.

### 7. Documentation

The site gets a section "Lint rules": a list with filters for group, level and platform, and one page per lint. Each page is generated from `lints/pages/`, and its examples run as tests, so a page cannot claim what the lint does not do. Codes that are errors stay in "Diagnostic codes", split by area. `opentide explain`, the editor and the MCP server show the same text.

### 8. Implementation order

1. The catalogue, the settings, the levels and allow comments, with the proofs of 6.1; `lint`, `validate`, the language server and MCP read one resolver. The unknown-table change of section 3.
2. The lints that need no MIR, and RFC 0046's two.
3. The documentation section, starting with the lints of today.
4. On the MIR, as languages lower: reliability first, then the rest, with the proofs of 6.2.

Steps 1 to 3 wait for nothing else. Step 4 follows the crate `opentide-mir` and its evaluator.

## Drawbacks

- Ninety codes, each with a level, is a lot to know. Groups and defaults are there so that most teams never open the file.
- A finding can be accepted with a poor reason. The reason is in the diff, where a reviewer sees it.
- Proving the lints on the MIR costs more than writing them, and holds only as far as the lowering is right.

## Alternatives

- **Keep three levels and stop using `--strict` in pipelines.** Then nothing blocks, and a team that wants tests enforced has no way to say so.
- **A code setting always beats a group setting.** It protects an `off` in `[codes]`, and it adds a second rule to the one order that `backtest.toml` has. `--plan` shows where a level came from.
- **Accept findings in a central file.** The reason would be far from the rule, and would go stale when the rule moves.
- **Read `lint.toml` from the base branch in CI,** as the backtest does. A pull request that tightens a lint and fixes the rules would then be judged by the old file, and one that changes the filename style could never pass.
- **Test the settings and prove nothing.** The trial found a mistake in the schedule's arithmetic itself, of a kind that examples rarely hit.

## Unresolved questions

1. Which default delay should `schedule_gap` assume for a source that declares none? This RFC says zero, which misses real gaps and invents none.
2. Should `false_positives_empty` be `advisory` on High and Critical rules by default? More than half of public rules would get it.

## References

- [specs/linting.md](../specs/linting.md), [lints/catalogue.toml](../lints/catalogue.toml) and [lints/pages/](../lints/pages)
- [Microsoft: scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [Kusto best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices), [Kusto join](https://learn.microsoft.com/en-us/kusto/query/join-operator)
- [Google: YARA-L best practices](https://docs.cloud.google.com/chronicle/docs/detection/yara-l-best-practices)
- [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid)
