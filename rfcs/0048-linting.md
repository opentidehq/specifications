# RFC 0048: Linting: levels, groups, team settings, and lints that find rules that cannot fire

- **RFC:** 0048
- **Title:** Linting: levels, groups, team settings, and lints that find rules that cannot fire
- **Author:** opentide maintainers
- **Status:** accepted
- **Created:** 2026-12-24
- **Accepted:** 2026-12-25
- **Spec:** [`specs/linting.md`](../specs/linting.md) 1.5 (new, `lint.policy::1.0`), with [`lints/`](../lints) and `fixtures/linting/`. Where this RFC and the spec differ, the spec wins.
- **Extends:** question 1, adds `specs/linting.md`
- **Related:** [RFC 0040](0040-query-contracts.md) (section 12: lints that need no contract), [RFC 0044](0044-evasion-lints.md) (evasion lints), [RFC 0045](0045-detection-mir.md) (the MIR), [RFC 0046](0046-rule-unit-tests.md) (rule tests), [RFC 0047](0047-visibility-check-and-sync.md) (log health), [RFC 0051](0051-visibility-2.0.md) (visibility)

## Summary

opentide gets one design for all of its lints: five levels, eight groups, conditions in `lint.toml`, a comment that accepts one finding with a reason, and a documentation page per lint. The lists of lints become data.

On top of it come 15 lints that public rules show a need for. The most useful ones find rules that deploy without an error and can never alert.

The normative text is [specs/linting.md](../specs/linting.md). The companion page, with more examples from public rules, is [What else could opentide lint?](https://claude.ai/artifact/T6RjHzBwS5gw9PptBAzwyr).

## Motivation

**Broken rules look healthy.** Of 2,567 rules in Microsoft's public Sentinel repository, seven can never alert. "Cisco Duo, New access device" compares each device with a list built from the same logs, so no device is ever new. Another joins today's tokens with a history its schedule never lets it read. Both validate, deploy and run every day.

**Today's lints drown that out.** opentide 1.4.1 warns on 1,663 of those rules. One code, `kql_unknown_table`, causes nearly all of it: without it, 215 rules get a warning. The test had no `visibility.toml`, as a new user has none.

**A team cannot say what it wants.** `lint.toml` sets a level per code for the whole workspace. It cannot say "critical rules in production must have tests", or "drafts are left alone", or "this finding was looked at, and here is why it stays". A generated pipeline runs `lint --strict`, so a lint either blocks the pull request or is hidden from it.

**The documentation does not explain lints.** All 774 codes share one generated page of 811 KB, most without a real example.

Eight proposals add lints at once. Without one design, each would bring its own levels and settings.

## Detailed design

### 1. Affected specs

| Spec | Change |
|---|---|
| [specs/linting.md](../specs/linting.md) (new) | Levels, groups, the file, conditions, allow comments, pages |
| [lints/](../lints) (new) | The catalogue of 90 lints, and a page for each of the 15 of this RFC |
| [specs/configuration.md](../specs/configuration.md) | `lint.toml` in the table of files |
| [specs/validation.md](../specs/validation.md) | The level `advisory`, which `--strict` does not fail on, beside error, warning and info; the `lint_*` codes; and a pointer for the platform advisories |
| [specs/backtest.md](../specs/backtest.md) | Its conditions mean what those of `specs/linting.md` do, and are read by the same code |

RFCs 0046, 0047, 0049, 0050 and 0051 add lints of their own. Each brings the catalogue entries and pages for its codes when it is accepted.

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

`kql_unknown_table` and `kql_table_not_declared` are judged once per workspace: one finding per table, with the rules that read it and one fix, to declare it. Each rule that reads the table keeps its own settings, and the finding takes the highest level among them. An unknown table is `info` while the workspace has no `visibility.toml`, since opentide cannot know a custom table or a parser from a solution. With one, it is a `warning`. [RFC 0051](0051-visibility-2.0.md) (draft) turns that file into a folder. Once it is accepted, "no `visibility.toml`" means that neither the file nor the folder exists.

### 4. The lints

The pages in [lints/pages/](../lints/pages) define each: why, how it is found, the fix, when to ignore it, examples and evidence.

| Reliability | Level | Finds | On public rules |
|---|---|---|---|
| [`baseline_includes_row`](../lints/pages/baseline_includes_row.toml) | `warning` | The set of known values already holds the event it is compared with. | Sentinel: 7 of 2,567, read 7, real 7 |
| [`schedule_gap`](../lints/pages/schedule_gap.toml) | `warning` | The look-back is shorter than the interval plus the query's window and the arrival delay, so events between runs are missed. | Elastic: 26 of 193, read 26, real 26. Sentinel: 1,039 of 2,567 have no overlap between runs, and are reported only once a source declares a delay |
| [`test_always_true`](../lints/pages/test_always_true.toml) | `warning` | A test holds for every event that has the field. | Lowered queries: 2 of 19,435, read 2, real 2 |
| [`window_past_lookback`](../lints/pages/window_past_lookback.toml) | `warning` | The query asks for more time than the rule's schedule lets it read. | Sentinel: 39 of 2,567, read 39, real 39 |
| [`query_dead_branch`](../lints/pages/query_dead_branch.toml) | `info` | A branch or search never changes the result. | Sentinel: not counted, read 1, real 1 |
| [`join_drops_rows`](../lints/pages/join_drops_rows.toml) | `info` | A join keeps one left row per key, and a later test needs the ones it dropped. | Lowered queries: 28 of 3,928, read 28, real 20 |
| [`name_unused`](../lints/pages/name_unused.toml) | `info` | The query defines a name that nothing reads. | Sentinel: 32 of 2,567, read 20, real 20 |

| Performance | Level | Finds | On public rules |
|---|---|---|---|
| [`query_slow_measured`](../lints/pages/query_slow_measured.toml) | `advisory` | The platform measured a run longer than the budget. | Not measured |
| [`result_recomputed`](../lints/pages/result_recomputed.toml) | `advisory` | The same part of the query is computed more than once. | Sentinel: 196 of 2,567, read 20, real 16 |
| [`case_folded_compare`](../lints/pages/case_folded_compare.toml) | `info` | A column is lower-cased only to compare it. | Sentinel: 26 of 2,567, read 20, real 20. Lowered queries: 9, read 9, real 9 |

| Noise | Level | Finds | On public rules |
|---|---|---|---|
| [`indicators_undated`](../lints/pages/indicators_undated.toml) | `info` | Hashes or addresses are written into the query with no review date. | Sentinel: 6 of 2,567, read 7, real 6 |

| Triage | Level | Finds | On public rules |
|---|---|---|---|
| [`entities_missing`](../lints/pages/entities_missing.toml) | `advisory` | The alert names no user, host or address, and the query returns one. | Sentinel: 234 of 2,567, read 20, real 13 |
| [`false_positives_empty`](../lints/pages/false_positives_empty.toml) | `info` | The rule says nothing about its false alarms. | Sigma: 1,953 of 3,779. Elastic: 1,259 of 2,349. It stays at `info`, because it speaks about half of all rules. A team raises it where it matters, such as on critical rules |

| Hygiene | Level | Finds | On public rules |
|---|---|---|---|
| [`query_copied`](../lints/pages/query_copied.toml) | `warning` | Two rules on one platform run the same query. | Sentinel and Splunk: 33 of 4,828, read 33, real 33 |
| [`technique_removed`](../lints/pages/technique_removed.toml) | `advisory` | The rule names an ATT&CK technique that has been removed. | Sentinel: 134 of 2,214. Splunk: 157 of 2,238 |

"Read" counts the findings that were read, and "real" those worth acting on. The counts come from text searches over public rules in December 2026: 2,567 Sentinel, 2,261 Splunk, 2,349 Elastic and 3,779 Sigma. Claude judged the samples from the rule text alone, and nothing ran on a tenant. Built on the MIR, the numbers will move, so each lint MUST be measured again on the same corpora before it ships. A `warning` that was right in fewer than 80% of the findings read starts at `info`, and a lint that was right in fewer than half does not ship.

`join_drops_rows` was right in 15 of 35 findings as a text search, too few to ship. It then ran on lowered queries, and only where the left side can hold several rows per key and a later test reads a column of it that is not a key. That gives 28 findings on 3,928 queries, and 20 are real, so it ships as `info`. Eight of the 20 are one pattern by one author.

`test_always_true` and `case_folded_compare` ran on every public corpus, lowered: 19,435 queries in 12 languages ([RFC 0044, Evidence](0044-evasion-lints.md#on-every-public-corpus-before-tuning)). The first run called 1,165 queries always true, because a lone wildcard is how CrowdStrike and Sigma ask that a field exists. That is now left alone, and the two findings that remain are real.

**How they fit the lints that exist:**

- `schedule_gap` (RFC 0040) covers a window, a sequence and late logs in one number. It replaces Elastic's `eql_maxspan_lookback` and `eql_maxspan_window`, and Splunk's `splunk_coverage_gap`. Late logs count only for a source whose delay a person declared. `lookback_zero` and `splunk_latest_now` are about late logs alone, so they stay (Unresolved questions).
- `baseline_includes_row` (RFC 0040) also covers a set of known values, not only a mean and deviation. With a set no alert is possible. With a mean, the finding names the smallest group in which one is.
- `window_past_lookback` is about time a query asks for and never gets. RFC 0040's `time_never_read` is about hours that no run asks for.
- `query_never_matches` is an `error`, as RFC 0044 proposes.
- `entities_missing` replaces `microsoft_defender_no_entities` and becomes `advisory`, because the rule works.
- `kql_where_not_first` is retired. Of 20 findings read, one was worth changing, and in four the fix would have changed the result: a filter after `summarize arg_max(...)` asks about the newest row ([opentidehq/opentide#4891](https://github.com/opentidehq/opentide/issues/4891)).
- `eql_case_sensitive` goes from `warning` to `info`. RFC 0044 read 20 findings of the same kind, and four were worth a change.

- **One mistake, one finding.** Where two lints see the same mistake, the catalogue's `yields_to` says which one is silent. The platform's own code wins over a general one: `spl_dataset_not_declared` over `logsource_undeclared`.

**A lint that cannot run says so.** For a query that does not lower, `lint --json` lists the MIR lints under `skipped`, with the number of blocks. Today that is every YARA rule, and the few queries the lowering refuses. Silence is never shown as a pass.

**Built once.** Ten of the 15 read the MIR, so they work in every language that lowers. Since opentide 1.6.0 that is all of them except YARA. Four read the rule file or the syntax tree and need no MIR: `technique_removed`, `query_copied`, `false_positives_empty` and `name_unused`. `query_slow_measured` reads what a tenant reports.

### 5. What is left out

| Idea | Why not |
|---|---|
| `has` for `contains` in KQL | 112 rules. Only 9 of 20 could change without changing the result. |
| A leading wildcard in SPL | 905 of 2,261 rules. The search is usually narrowed by something else, which `spl_wildcard` already checks. |
| SPL's `sort` limit of 10,000 rows | 28 rules. In the 12 read, the rows are grouped or few. |
| A sort at the end of a query | 111 rules. Wasted work that nobody would notice. |
| A tactic that does not fit its technique | 177 rules, 162 of them only because ATT&CK split a tactic. |
| A filter that could stand earlier | 42 Sentinel rules, 20 read, one worth changing. The rest follow an `extend`, a `project` or a `union`. Of Splunk's 345 text matches, 22 were read and none could move: the filter reads the column computed before it. |
| A value in a list that another covers | 97 Sigma rules on lowered queries, always true and mostly harmless. Where the short value starts inside another word (`iex` in `msiexec`), 28 are left, and 6 of them were worth a change. |
| Title wording | Taste. A team can set a filename pattern. |

### 6. What Verus proves

Settings decide what blocks a release, and a lint's message is acted on by agents that do not doubt it. Both are proved, in [Verus](https://github.com/verus-lang/verus), from the first commit, under the rules of RFC 0040, section 16: no `assume`, no `external_body`, every function ends and never panics.

| Crate | Holds |
|---|---|
| `opentide-schema`, module `configuration` | `match_path`, `applies` and `merge_overrides`. One proved copy, used by `lint.toml`, `backtest.toml` and [RFC 0052](0052-threat-simulation.md)'s `simulation.toml`. Backtest's own copy goes |
| `opentide-lint` (new, shared with [RFC 0044](0044-evasion-lints.md)) | The level, `fails`, `split`, the schedule and every lint on the MIR. It uses `opentide-check` for a proof's verdict |
| `opentide-core` | Its proved `*` pattern, extended with `?` for one character. There is no second matcher |

The settings and the arithmetic need no MIR, so they are built and proved first. `opentide-workspace` parses the TOML and the YAML and hands over plain values. It is tested, not proved.

| Function | Guarantee |
|---|---|
| `match_path` | A path matches a pattern exactly when [Path patterns](../specs/linting.md#path-patterns) says so |
| `applies` | An entry applies exactly when one block, or the finding's own block, meets every key it sets |
| `merge_overrides` | The merged list is exactly the one that [Layers](../specs/linting.md#layers) describes, order included, and loses no entry of either file |
| `resolve_level` | The level, the setting it came from and `allow` are exactly what [Which level applies](../specs/linting.md#which-level-applies) gives |
| `fails` | A run fails exactly when it is `--strict` and holds an `error` or a `warning` |
| `split` | Every finding is either reported or allowed. An allowed one has a comment with its code, its line and a reason |
| `schedule_gap` | No finding: every span of events is seen whole by some run. A finding: two events exist that no run sees together |
| `covered`, `always_true` | Dropping a covered value never changes the test. A test reported as always true holds for every text |
| `baseline_includes_row`, `window_past_lookback`, `result_recomputed`, `query_copied` | Section 6.2 |

#### 6.1 Settings, comments and the schedule

These contracts are to be implemented as they stand. [Appendix A](#appendix-a-the-contracts-of-section-61-in-full) holds the `spec` functions they name.

```rust
pub fn match_path(p: &Vec<Text>, t: &Vec<Text>) -> (r: bool)
    ensures r == path_matches(texts(p@), texts(t@));

/// `block` is None for a finding on the whole object.
pub fn applies(want: &Conditions, o: &Object, block: Option<usize>) -> (r: bool)
    requires block is Some ==> block->0 < o.blocks.len(),
    ensures r == applying(*want, *o, block);

/// An old entry keeps its place, replaced whole by the new one of its name. The rest of `new` follows, in its own order.
pub fn merge_overrides<'a>(old: &Vec<&'a Override>, new: &Vec<&'a Override>) -> (r: Vec<&'a Override>)
    requires distinct_names(old@), distinct_names(new@),
    ensures r@ == merged(old@, new@), distinct_names(r@);

/// `case` is the level of the finding's case in the catalogue, if it has one.
pub fn resolve_level(p: &Policy, l: &Lint, case: Option<Level>, o: &Object, block: Option<usize>) -> (r: Decision)
    requires block is Some ==> block->0 < o.blocks.len(),
    ensures r == level_of(*p, *l, case, *o, block);

pub fn fails(ls: &Vec<Level>, strict: bool) -> (r: bool)
    ensures r == exists|i: int| 0 <= i < ls.len() && failing(ls[i], strict);

/// For each finding, the comment that allows it, or None when it is reported.
pub fn split(fs: &Vec<Finding>, cs: &Vec<Comment>) -> (r: Vec<Option<usize>>)
    ensures
        r.len() == fs.len(),
        forall|i: int| 0 <= i < fs.len() ==> (r[i] is Some <==> allowed(cs@, fs[i])),
        forall|i: int| 0 <= i < fs.len() && r[i] is Some ==> r[i]->0 < cs.len() && covers(cs[r[i]->0 as int], fs[i]);

pub fn always_true(t: &TextTest) -> (r: bool)
    ensures
        r == (!t.negated && exists|k: int| 0 <= k < t.values.len() && passes_all(*t, t.values[k]@)),
        r ==> forall|s: Seq<char>| holds(*t, s);

pub fn covered(t: &TextTest, short: usize, long: usize) -> (r: bool)
    requires short < t.values.len(), long < t.values.len(), short != long,
    ensures
        r == covering(t.op, t.values[short as int]@, t.values[long as int]@),
        r ==> forall|s: Seq<char>| holds(*t, s) == holds_without(*t, long as int, s);
```

`always_true` names the values it knows, and not every test that holds for all texts. The two values `""` and `?*` under `glob` match everything together, and neither does alone.

The schedule, in the MIR's smallest unit of time:

```rust
/// Runs at k * every, each reading [k*every - delay - lookback, k*every - delay), of events that arrived by then.
pub open spec fn seen(every: int, lookback: int, delay: int, arrival: int, from: int, to: int) -> bool {
    exists|k: int| k * every - delay - lookback <= from && to < k * every - delay && to + arrival <= k * every
}
pub open spec fn enough(every: int, lookback: int, delay: int, span: int, arrival: int) -> bool {
    lookback + delay + 1 >= every + span + (if arrival > delay { arrival } else { delay + 1 })
}
pub fn schedule_gap(every: u64, lookback: u64, delay: u64, span: u64, arrival: u64) -> (gap: bool)
    ensures gap == !enough(every as int, lookback as int, delay as int, span as int, arrival as int);

pub proof fn no_gap_no_miss(every: int, lookback: int, delay: int, span: int, arrival: int, from: int, to: int)
    requires every > 0, delay >= 0, arrival >= 0, from <= to <= from + span, enough(every, lookback, delay, span, arrival),
    ensures seen(every, lookback, delay, arrival, from, to);
pub proof fn gap_misses(every: int, lookback: int, delay: int, span: int, arrival: int) -> (w: (int, int))
    requires every > 0, delay >= 0, arrival >= 0, span >= 0, lookback >= 0, !enough(every, lookback, delay, span, arrival),
    ensures w.0 <= w.1 <= w.0 + span, !seen(every, lookback, delay, arrival, w.0, w.1);
```

- **`span`** is the largest of: a sequence's or a step's `within`, a sliding window's size, a session's longest length, and the length of a time frame. A fixed time bin adds nothing, because `threshold_in_fixed_bins` covers it. Where one of them has no bound, the lint is silent.
- **`arrival`** is the longest delay that a person declared for the source, and zero without one. A delay that opentide measures itself, such as RFC 0047's nightly one, MUST NOT feed this lint: a number that changes each night would fail pull requests nobody touched.
- **`snap`**, such as Splunk's `-90m@m`, is ignored when it divides the interval, the look-back and the delay, and the declared delay is not above the built-in one. Every window then moves by the same amount.
- **Silent on the rest:** any other `snap`, `hours`, `reruns`, a stream, edges other than `[)`, and a source read by arrival time that declares a delay.

#### 6.2 The lints on the MIR

The meaning of a query is [RFC 0045](0045-detection-mir.md)'s, in the crate `opentide-semantics`: `well_formed`, `admits`, `runs`, `rows` and `meaning`. This RFC defines no other. An `Env` holds what neither the query nor the logs fix, such as a lookup's content. Each theorem is for every `Env` that `admits` allows.

```rust
/// Never: no row can pass. From: a row can pass only in a group of at least this many rows.
pub enum Holds { Never(Place), From(Place, u64) }
pub fn baseline_includes_row(m: &Module) -> (r: Vec<Holds>)
    requires well_formed(m@),
    ensures
        forall|i: int, e: Env, run: Run| 0 <= i < r.len() && admits(m@, e) && r[i] is Never && !depends_on_limit(m@, r[i]->Never_0)
            ==> rows(m@, filter_at(m@, r[i]->Never_0), e, run).len() == 0,
        forall|i: int, e: Env, run: Run, w: Tuple| 0 <= i < r.len() && admits(m@, e) && r[i] is From
            && rows(m@, filter_at(m@, r[i]->From_0), e, run).contains(w) ==> members(m@, r[i]->From_0, e, run, w) >= r[i]->From_1;

/// The range that a source is filtered to starts before the run's own window, in every run of the schedule.
pub fn window_past_lookback(m: &Module) -> (r: Vec<Place>)
    requires well_formed(m@),
    ensures forall|i: int, t: Trace, e: Env, k: int| 0 <= i < r.len() && admits(m@, e) && 0 <= k < runs(m@, t, e).len()
        ==> asked_from(m@, r[i], runs(m@, t, e)[k], e) < runs(m@, t, e)[k].start;

/// `once` on the plan changes no alert.
pub proof fn stored_once(m: Module, plan: Name)
    requires well_formed(m), engine_free(m, plan), reads_no_param(m, plan),
    ensures forall|t: Trace, e: Env| admits(m, e) && admits(with_once(m, plan), e)
        ==> meaning(m, t, e) == meaning(with_once(m, plan), t, e);

/// Two rules with the same query and trigger. Schedules may differ, so the claim is about one run.
pub fn same_query(a: &Module, b: &Module) -> (r: bool)
    requires well_formed(a@), well_formed(b@),
    ensures r ==> same_trigger(a@, b@) && forall|e: Env, f: Env, run: Run| admits(a@, e) && admits(b@, f) && same_but_picks(e, f)
        ==> rows(a@, main(a@), e, run) == rows(b@, main(b@), f, run);
```

- `depends_on_limit` marks a set with a `max`, such as the first 200 values. That finding is the catalogue's case of level `info`, and its message names the limit.
- `From` is for `x > mean + k * deviation` with a constant k above zero. The number is the smallest n with (n - 1)² > k²n for a sample deviation, and with n - 1 > k² for a population one.
- `asked_from` is the lower bound on `$time` that the filter sets in that run. A range inside an `any` counts by its latest start.
- `engine_free` holds when the plan, through every `ref`, has no box and nothing the engine picks. Two reads may differ there on purpose. An open value is one answer for the whole module, so it does no harm.
- `same_query` is false for a module with a pick or a box. `query_copied` may still report such a pair, and then claims only that the texts are the same.
- `query_never_matches` is stated in RFC 0044, section 6. `join_drops_rows`, `case_folded_compare` and `query_dead_branch` get theorems of the same form: a second left row with one key exists on some trace, the two comparisons agree on every ASCII text, and dropping the branch changes no row.
- A contract that only says "if reported, then" is met by a function that reports nothing. Each of those MUST also have a fixture on which it reports.

#### 6.3 What was tried

On opentide's pinned Verus, with no `assume` and no `external_body`, on small models with the contracts above:

| Verified | Not tried |
|---|---|
| All of section 6.1: `match_path`, `applies`, `merge_overrides`, `resolve_level`, `fails`, `split`, `always_true`, `covered`, and `schedule_gap` with both theorems | All of section 6.2, whose definitions wait for `opentide-semantics` |

With the functions of RFC 0044 the trial has 143 verified items and no error. Sixty planted mistakes were all refused. Among them: a merge that puts new entries first, an override that forgets an earlier `allow = false`, `*` crossing a folder, `advisory` failing a strict run, a comment without a reason, and a schedule one tick short.

**Not proved,** and why: whether a finding is useful (samples, section 4), the lookups in ATT&CK and the rule file (tests), the time a platform reports, the words of a message, and `name_unused`, which reads a syntax tree and claims nothing about rows.

### 7. Documentation

The site gets a section "Lint rules": a list with filters for group, level and platform, and one page per lint. Each page is generated from `lints/pages/`, and its examples run as tests, so a page cannot claim what the lint does not do. Codes that are errors stay in "Diagnostic codes", split by area. `opentide explain`, the editor and the MCP server show the same text.

### 8. Implementation order

1. The catalogue, the settings, the levels and allow comments, with the proofs of 6.1; `lint`, `validate`, the language server and MCP read one resolver. The unknown-table change of section 3.
2. The lints that need no MIR, and RFC 0046's two.
3. The documentation section, starting with the lints of today.
4. On the MIR: reliability first, then the rest, with the proofs of 6.2. A page needs three definitions from a language's profile, and this step adds the ones a profile lacks: the operators that ignore case, how it asks that a field exists, and which columns hold one value.

No step waits for anything else. The crates `opentide-semantics`, `opentide-mir` and `opentide-lower` that step 4 needs are in opentide 1.6.0.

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

None. `schedule_gap` assumes no delay for a source that declares none, which misses real gaps and invents none. A measured default would be an update of the spec. Until there is one, `lookback_zero` and `splunk_latest_now` stay.

## References

- [specs/linting.md](../specs/linting.md), [lints/catalogue.toml](../lints/catalogue.toml) and [lints/pages/](../lints/pages)
- [Microsoft: scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [Kusto best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices), [Kusto join](https://learn.microsoft.com/en-us/kusto/query/join-operator)
- [Google: YARA-L best practices](https://docs.cloud.google.com/chronicle/docs/detection/yara-l-best-practices)
- [Adversarial Detection Engineering framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework), Nikolas Bielski and Daniel Koifman, MIT licence: the classes behind the group `evasion` ([RFC 0044](0044-evasion-lints.md#credit))
- [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid)

## Appendix A: The contracts of section 6.1 in full

These are the definitions that Verus accepted, with the types they need. Only its trigger annotations are left out.

**Path patterns**

```rust
pub type Text = Vec<char>;
/// One segment: `*` is any run of characters, none too, `?` is one character, any other character is itself.
pub open spec fn segment_matches(p: Seq<char>, t: Seq<char>) -> bool decreases p.len() + t.len() {
    if p.len() == 0 { t.len() == 0 }
    else if p[0] == '*' { segment_matches(p.skip(1), t) || (t.len() > 0 && segment_matches(p, t.skip(1))) }
    else { t.len() > 0 && (p[0] == '?' || p[0] == t[0]) && segment_matches(p.skip(1), t.skip(1)) }
}
/// A segment that is exactly `**` is any run of whole segments, none too. Any other segment matches one.
pub open spec fn path_matches(p: Seq<Seq<char>>, t: Seq<Seq<char>>) -> bool decreases p.len() + t.len() {
    if p.len() == 0 { t.len() == 0 }
    else if p[0] == seq!['*', '*'] { path_matches(p.skip(1), t) || (t.len() > 0 && path_matches(p, t.skip(1))) }
    else { t.len() > 0 && segment_matches(p[0], t[0]) && path_matches(p.skip(1), t.skip(1)) }
}
/// The segments of a path: the texts between its slashes.
pub open spec fn segments(s: Seq<char>) -> Seq<Seq<char>> decreases s.len() {
    if s.len() == 0 { seq![s] }
    else if s.last() == '/' { segments(s.drop_last()).push(Seq::empty()) }
    else { let r = segments(s.drop_last()); r.drop_last().push(r.last().push(s.last())) }
}
pub open spec fn texts(v: Seq<Text>) -> Seq<Seq<char>> { v.map_values(|t: Text| t@) }
```

**Conditions**

```rust
pub enum Key { Kinds, Paths, ObjectivePriority, Platforms, Tenants, Severity, Status, Flags, Uses }
/// None: the key is not written. An empty list is refused by validation, and matches nothing here.
pub struct Conditions {
    pub kinds: Option<Vec<Text>>, pub paths: Option<Vec<Text>>, pub objective_priority: Option<Vec<Text>>,
    pub platforms: Option<Vec<Text>>, pub tenants: Option<Vec<Text>>, pub severity: Option<Vec<Text>>,
    pub status: Option<Vec<Text>>, pub flags: Option<Vec<Text>>, pub uses: Option<Vec<Text>>,
}
/// What one platform block has. A key it lacks is an empty list.
pub struct Block {
    pub platforms: Vec<Text>, pub tenants: Vec<Text>, pub severity: Vec<Text>, pub status: Vec<Text>,
    pub flags: Vec<Text>, pub uses: Vec<Text>,
}
pub struct Object { pub kinds: Vec<Text>, pub paths: Vec<Text>, pub objective_priority: Vec<Text>, pub blocks: Vec<Block> }
impl Conditions {
    pub open spec fn get(self, k: Key) -> Option<Vec<Text>> {
        match k {
            Key::Kinds => self.kinds, Key::Paths => self.paths, Key::ObjectivePriority => self.objective_priority,
            Key::Platforms => self.platforms, Key::Tenants => self.tenants, Key::Severity => self.severity,
            Key::Status => self.status, Key::Flags => self.flags, Key::Uses => self.uses,
        }
    }
    pub open spec fn sets(self, k: Key) -> bool { self.get(k) is Some }
    pub open spec fn of(self, k: Key) -> Seq<Text> { self.get(k)->0@ }
}
impl Object {
    /// What the object, or its block `b`, has under a key. Without a block, a block's key is an empty list.
    pub open spec fn of(self, b: int, k: Key) -> Seq<Text> {
        match k {
            Key::Kinds => self.kinds@, Key::Paths => self.paths@, Key::ObjectivePriority => self.objective_priority@,
            _ => if 0 <= b < self.blocks.len() {
                let x = self.blocks[b];
                match k {
                    Key::Platforms => x.platforms@, Key::Tenants => x.tenants@, Key::Severity => x.severity@,
                    Key::Status => x.status@, Key::Flags => x.flags@, _ => x.uses@,
                }
            } else { Seq::empty() },
        }
    }
}
/// The blocks a finding is judged by: its own; for a finding on the whole object every block; and the
/// object alone, as block 0, when it has none.
pub open spec fn candidate(o: Object, block: Option<usize>, b: int) -> bool {
    match block {
        Some(i) => b == i,
        None => 0 <= b < o.blocks.len() || (o.blocks.len() == 0 && b == 0),
    }
}
/// Paths are matched as patterns. Every other key compares whole texts, letter case included.
pub open spec fn value_meets(k: Key, want: Seq<char>, have: Seq<char>) -> bool {
    if k == Key::Paths { path_matches(segments(want), segments(have)) } else { want == have }
}
pub open spec fn meets(k: Key, want: Seq<Text>, have: Seq<Text>) -> bool {
    exists|i: int, j: int| 0 <= i < want.len() && 0 <= j < have.len() && value_meets(k, want[i]@, have[j]@)
}
pub open spec fn block_meets(want: Conditions, o: Object, b: int) -> bool {
    forall|k: Key| want.sets(k) ==> meets(k, want.of(k), o.of(b, k))
}
pub open spec fn applying(want: Conditions, o: Object, block: Option<usize>) -> bool {
    exists|b: int| candidate(o, block, b) && block_meets(want, o, b)
}
```

**Merging**

```rust
pub enum Level { Error, Warning, Advisory, Info, Off }
/// A name on the left of a level. No code has a group's name, so the two never meet.
pub enum Name { Code(u32), Group(u32) }
pub struct Set { pub name: Name, pub level: Level }
pub struct Override { pub name: Text, pub conditions: Conditions, pub codes: Vec<Set>, pub allow: Option<bool> }
pub open spec fn distinct_names(s: Seq<&Override>) -> bool {
    forall|i: int, j: int| 0 <= i < j < s.len() ==> (s[i]).name@ != (s[j]).name@
}
pub open spec fn name_in(s: Seq<&Override>, n: Seq<char>) -> bool { exists|i: int| 0 <= i < s.len() && (s[i]).name@ == n }
/// The entry of `new` with this name, or the old one.
pub open spec fn replaced<'a>(e: &'a Override, new: Seq<&'a Override>) -> &'a Override decreases new.len() {
    if new.len() == 0 { e } else if new.last().name@ == e.name@ { new.last() } else { replaced(e, new.drop_last()) }
}
/// The entries of `new` whose name `old` does not have, in `new`'s order.
pub open spec fn added<'a>(old: Seq<&'a Override>, new: Seq<&'a Override>) -> Seq<&'a Override> decreases new.len() {
    if new.len() == 0 { Seq::empty() }
    else if name_in(old, new.last().name@) { added(old, new.drop_last()) }
    else { added(old, new.drop_last()).push(new.last()) }
}
pub open spec fn merged<'a>(old: Seq<&'a Override>, new: Seq<&'a Override>) -> Seq<&'a Override> {
    old.map_values(|e: &'a Override| replaced(e, new)) + added(old, new)
}
```

**The level**

```rust
pub struct Lint { pub code: u32, pub group: u32, pub check: u32, pub level: Level }
pub struct CheckLevel { pub check: u32, pub level: Level }
/// lint.toml, merged. `codes` holds [codes] and every [<check>.codes].
pub struct Policy<'a> { pub severity: Vec<CheckLevel>, pub codes: Vec<Set>, pub overrides: Vec<&'a Override> }
pub enum From { Default, Check, Codes(Name), Override(usize, Name) }
pub struct Decision { pub level: Level, pub from: From, pub allow: bool }
pub open spec fn set_to(s: Seq<Set>, n: Name) -> Option<Level> decreases s.len() {
    if s.len() == 0 { None } else if s.last().name == n { Some(s.last().level) } else { set_to(s.drop_last(), n) }
}
pub open spec fn severity_of(s: Seq<CheckLevel>, c: u32) -> Option<Level> decreases s.len() {
    if s.len() == 0 { None } else if s.last().check == c { Some(s.last().level) } else { severity_of(s.drop_last(), c) }
}
/// Step 1, the catalogue. `case` is the level of the finding's case, if it has one.
pub open spec fn step1(l: Lint, case: Option<Level>) -> Decision {
    let level = if case is Some { case->0 } else { l.level };
    Decision { level, from: From::Default, allow: true }
}
/// Step 2, the check's severity.
pub open spec fn step2(d: Decision, p: Policy, l: Lint) -> Decision {
    match severity_of(p.severity@, l.check) { Some(level) => Decision { level, from: From::Check, ..d }, None => d }
}
/// Step 3, [codes]: the group, then the code.
pub open spec fn step3(d: Decision, p: Policy, l: Lint, n: Name) -> Decision {
    match set_to(p.codes@, n) { Some(level) => Decision { level, from: From::Codes(n), ..d }, None => d }
}
/// The name by which a table sets the lint: a code beats its group.
pub open spec fn named(s: Seq<Set>, l: Lint) -> Option<Name> {
    if set_to(s, Name::Code(l.code)) is Some { Some(Name::Code(l.code)) }
    else if set_to(s, Name::Group(l.group)) is Some { Some(Name::Group(l.group)) } else { None }
}
/// Step 4, the first n entries of [[overrides]], in file order.
pub open spec fn step4(d: Decision, es: Seq<&Override>, l: Lint, o: Object, block: Option<usize>) -> Decision decreases es.len() {
    if es.len() == 0 { d } else {
        let before = step4(d, es.drop_last(), l, o, block);
        let e = es.last();
        match named(e.codes@, l) {
            Some(n) => if applying(e.conditions, o, block) {
                Decision {
                    level: set_to(e.codes@, n)->0,
                    from: From::Override((es.len() - 1) as usize, n),
                    allow: if e.allow is Some { e.allow->0 } else { before.allow },
                }
            } else { before },
            None => before,
        }
    }
}
pub open spec fn level_of(p: Policy, l: Lint, case: Option<Level>, o: Object, block: Option<usize>) -> Decision {
    let start = step2(step1(l, case), p, l);
    let codes = step3(step3(start, p, l, Name::Group(l.group)), p, l, Name::Code(l.code));
    step4(codes, p.overrides@, l, o, block)
}
```

**Strict runs and comments**

```rust
pub open spec fn failing(l: Level, strict: bool) -> bool { strict && (l == Level::Error || l == Level::Warning) }
pub struct Finding { pub code: u32, pub line: u32, pub allow: bool }
pub struct Comment { pub code: u32, pub first: u32, pub last: u32, pub reason_len: u32 }
pub open spec fn covers(c: Comment, f: Finding) -> bool {
    f.allow && c.reason_len > 0 && c.code == f.code && c.first <= f.line <= c.last
}
pub open spec fn allowed(cs: Seq<Comment>, f: Finding) -> bool { exists|k: int| 0 <= k < cs.len() && covers(cs[k], f) }
```

**Text tests.** The texts are already folded for the test's `case`.

```rust
pub enum Op { Eq, Contains, Prefix, Suffix, Glob }
/// A test with `match: any`. `many` is the wildcard for any run, `one` the one for one character, if it has one.
pub struct TextTest { pub op: Op, pub negated: bool, pub values: Vec<Text>, pub many: char, pub one: Option<char> }
pub open spec fn glob(p: Seq<char>, t: Seq<char>, many: char, one: Option<char>) -> bool decreases p.len() + t.len() {
    if p.len() == 0 { t.len() == 0 }
    else if p[0] == many { glob(p.skip(1), t, many, one) || (t.len() > 0 && glob(p, t.skip(1), many, one)) }
    else { t.len() > 0 && (Some(p[0]) == one || p[0] == t[0]) && glob(p.skip(1), t.skip(1), many, one) }
}
pub open spec fn matches(t: TextTest, v: Seq<char>, s: Seq<char>) -> bool {
    match t.op {
        Op::Eq => s == v,
        Op::Contains => exists|i: int| 0 <= i <= s.len() - v.len() && s.subrange(i, i + v.len()) == v,
        Op::Prefix => v.len() <= s.len() && s.take(v.len() as int) == v,
        Op::Suffix => v.len() <= s.len() && s.skip(s.len() - v.len()) == v,
        Op::Glob => glob(v, s, t.many, t.one),
    }
}
pub open spec fn some_value(t: TextTest, s: Seq<char>) -> bool { exists|k: int| 0 <= k < t.values.len() && matches(t, t.values[k]@, s) }
/// The test on a field that holds the text `s`.
pub open spec fn holds(t: TextTest, s: Seq<char>) -> bool { some_value(t, s) != t.negated }
/// The test without its value `long`.
pub open spec fn holds_without(t: TextTest, long: int, s: Seq<char>) -> bool {
    (exists|k: int| 0 <= k < t.values.len() && k != long && matches(t, t.values[k]@, s)) != t.negated
}
pub open spec fn passes_all(t: TextTest, v: Seq<char>) -> bool {
    match t.op {
        Op::Eq => false,
        Op::Glob => v.len() > 0 && forall|i: int| 0 <= i < v.len() ==> v[i] == t.many,
        _ => v.len() == 0,
    }
}
pub open spec fn covering(op: Op, short: Seq<char>, long: Seq<char>) -> bool {
    match op {
        Op::Contains => exists|i: int| 0 <= i <= long.len() - short.len() && long.subrange(i, i + short.len()) == short,
        Op::Prefix => short.len() <= long.len() && long.take(short.len() as int) == short,
        Op::Suffix => short.len() <= long.len() && long.skip(long.len() - short.len()) == short,
        _ => short == long,
    }
}
```
