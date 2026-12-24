# RFC 0048: Linting: levels, groups, team settings, and lints for rules that cannot fire or are easy to evade

- **RFC:** 0048
- **Title:** Linting: levels, groups, team settings, and lints for rules that cannot fire or are easy to evade
- **Author:** opentide maintainers
- **Status:** draft
- **Created:** 2026-12-24
- **Includes:** [RFC 0044](0044-evasion-lints.md) (evasion lints), folded in on 2026-12-24 as sections 9 to 19 and Appendix B
- **Related:** [RFC 0040](0040-query-contracts.md) (section 12: lints that need no contract), [RFC 0045](0045-detection-mir.md) (the MIR), [RFC 0046](0046-rule-unit-tests.md) (rule tests), [RFC 0047](0047-visibility-check-and-sync.md) (log health), [RFC 0051](0051-visibility-2.0.md) (visibility)

## Summary

opentide gets one design for all of its lints: five levels, eight groups, conditions in `lint.toml`, a comment that accepts one finding with a reason, and a documentation page per lint. The lists of lints become data.

On top of it come 17 lints that public rules show a need for. The most useful ones find rules that deploy without an error and can never alert.

A second set of lints finds rules that work and are easy to walk around. Sections 9 to 19 go through the 17 classes of the Adversarial Detection Engineering framework and say, for each, what opentide reports, how it finds it and at which level.

The normative text is [specs/linting.md](../specs/linting.md). The companion page, with more examples from public rules, is [What else could opentide lint?](https://claude.ai/artifact/T6RjHzBwS5gw9PptBAzwyr).

## Motivation

**Broken rules look healthy.** Of 2,567 rules in Microsoft's public Sentinel repository, seven can never alert. "Cisco Duo, New access device" compares each device with a list built from the same logs, so no device is ever new. Another joins today's tokens with a history its schedule never lets it read. Both validate, deploy and run every day.

**Today's lints drown that out.** opentide 1.4.1 warns on 1,663 of those rules. One code, `kql_unknown_table`, causes nearly all of it: without it, 215 rules get a warning. The test had no `visibility.toml`, as a new user has none.

**A team cannot say what it wants.** `lint.toml` sets a level per code for the whole workspace. It cannot say "critical rules in production must have tests", or "drafts are left alone", or "this finding was looked at, and here is why it stays". A generated pipeline runs `lint --strict`, so a lint either blocks the pull request or is hidden from it.

**The documentation does not explain lints.** All 774 codes share one generated page of 811 KB, most without a real example.

Several proposals add lints at once. Without one design, each would bring its own levels and settings.

### Why lint for evasion

Elastic's public rule *AWS EC2 Encryption Disabled* ends with this exclusion:

```text
and not user_agent.original: (*Terraform*)
```

The caller writes the user agent. Anyone who sends the word "Terraform" turns the rule off. The query is
valid, its tests pass and its results look right, so nothing tells the author. A reviewer who knows the
trick sees it in seconds, and nobody reviews thousands of rules that way.

A lint can, because the fault is in the shape of the query: an exclusion that every alert has to get past,
resting on a value the attacker chooses. The finding arrives while the rule is being written, in the editor,
in `opentide lint`, and through MCP for a coding agent.

### Are the evasion lints useful?

A prototype ran on 2,440 public Elastic rules, and random samples of its findings were read by hand
([Evidence](#evidence-for-the-evasion-lints)). Three findings were right most of the time: exclusions on text the attacker writes
(20 of 25), `powershell.exe` without `pwsh.exe` (19 of 20), and thresholds counted in fixed time bins (17 of
20). They are warnings, and touch 301 rules, 12%.

The others were right less often, or are true but may have no fix. Those are worth a question and not a
warning. The notes that could be counted touch 441 rules, 18%, and 333 of those get exactly one. A pull
request checks only the rules it changes, so an author sees one or two at a time.

A rule with no finding is not hard to evade. It has none of the faults these lints know.

### Why the evasion lints read the MIR

The alternative is to read each language's syntax tree. Exclusions, name lists and joins look different in
each, so every parser package would need code that finds them, and every lint would depend on all of it. The
MIR of RFC 0045 does that work once, for proofs and lints alike. It also records what a syntax tree does not
say:

| The MIR records | Classes that need it |
|---|---|
| Where a column came from: its lineage | 1-02, 3-02, 3-03, 4-02 |
| Whether every alert has to pass a condition: its position | 1-01, 3-01, 3-05, 4-01, 4-03 |
| What a test gives when the field is missing, and how it treats letter case | 1-01, 4-04 |
| Limits nobody wrote, with where they come from | 3-06 |
| The schedule and the query's own windows | 3-03 |
| Text the query compares with, in one form for every language | 2-01 to 2-04, 3-04 |

No class was found that needs the syntax tree. The MIR keeps the span of each part, so a finding still
points at the words the author wrote.

The cost is time. Until a language lowers, it has none of these lints.

## Detailed design

### 1. Affected specs

| Spec | Change |
|---|---|
| [specs/linting.md](../specs/linting.md) (new, draft) | Levels, groups, the file, conditions, allow comments, pages |
| [lints/](../lints) (new) | The catalogue of 96 lints, the evasion lints included, and 17 pages. The pages of the evasion lints come on acceptance |
| `specs/evasion.md` (new) | On acceptance: the 17 classes, the evasion lints and the lists (sections 9 to 13 and Appendix B) |
| `specs/configuration.md` | On acceptance: `lint.toml` in the table of files |
| `specs/validation.md` | On acceptance: the level `advisory`, which `--strict` does not fail on, beside error, warning and info; the `lint_*` codes; the codes of the evasion lints, reported by the `queries` check of `opentide lint`; and a pointer for the platform advisories |
| `specs/backtest.md` | On acceptance: its conditions and path patterns are those of `specs/linting.md`, read by the same code |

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
| [`test_always_true`](../lints/pages/test_always_true.toml) | `warning` | A test holds for every event that has the field. | Sigma: 1 of 3,779, read 1, real 1 |
| [`window_past_lookback`](../lints/pages/window_past_lookback.toml) | `warning` | The query asks for more time than the rule's schedule lets it read. | Sentinel: 39 of 2,567, read 39, real 39 |
| [`query_dead_branch`](../lints/pages/query_dead_branch.toml) | `info` | A branch, list value or search never changes the result. | Sentinel: not counted, read 1, real 1 |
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

- `schedule_gap` (RFC 0040) covers a window, a sequence and late logs in one number. It replaces Elastic's `eql_maxspan_lookback` and `eql_maxspan_window`, and Splunk's `splunk_coverage_gap`. Late logs count only for a source whose delay a person declared. `lookback_zero` and `splunk_latest_now` are about late logs alone, so they stay until question 1 is settled.
- `baseline_includes_row` (RFC 0040) also covers a set of known values, not only a mean and deviation. With a set no alert is possible. With a mean, the finding names the smallest group in which one is.
- `window_past_lookback` is about time a query asks for and never gets. RFC 0040's `time_never_read` is about hours that no run asks for.
- `query_never_matches`, `schedule_gap` and `limit_fillable` are RFC 0040's. **This RFC changes one level there:** `query_never_matches` becomes an `error`, not a `warning`, because a rule that can never alert is broken whatever its author meant.
- `filter_late` replaces `kql_where_not_first`, and `entities_missing` replaces `microsoft_defender_no_entities`. Both become `advisory`, because the rule works.

- **One mistake, one finding.** Where two lints see the same mistake, the catalogue's `yields_to` says which one is silent. The platform's own code wins over a general one: `spl_dataset_not_declared` over `logsource_undeclared`, `eql_case_sensitive` over `letter_case_exact`.

**A lint that cannot run says so.** Until a language lowers, `lint --json` lists its MIR lints under `skipped`, with the number of blocks. Silence is never shown as a pass.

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

Settings decide what blocks a release, and a lint's message is acted on by agents that do not doubt it. Both are proved, in [Verus](https://github.com/verus-lang/verus), from the first commit, under the rules of RFC 0040, section 16: no `assume`, no `external_body`, every function ends and never panics.

| Crate | Holds |
|---|---|
| `opentide-schema`, module `configuration` | `match_path`, `applies` and `merge_overrides`. One proved copy, used by `lint.toml`, `backtest.toml` and [RFC 0052](0052-threat-simulation.md)'s `simulation.toml`. Backtest's own copy goes |
| `opentide-lint` (new) | The level, `fails`, `split`, the schedule and every lint on the MIR. It uses `opentide-check` for a proof's verdict |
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
| `baseline_includes_row`, `window_past_lookback`, `result_recomputed`, `filter_late`, `query_copied` | Section 6.2 |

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
/// Nor does the filter, moved below its input.
pub proof fn moved_down(m: Module, f: Place)
    requires well_formed(m), movable(m, f),
    ensures forall|t: Trace, e: Env| admits(m, e) && admits(moved(m, f), e) ==> meaning(m, t, e) == meaning(moved(m, f), t, e);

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
- `movable` holds when every column the filter reads passes the node unchanged, nothing in the filter can fail the run or asks a box, the input is engine-free, and the node neither counts nor limits rows across the filter's cut. A `map` that sets a column again, as in `x = lower(x)`, does not pass it unchanged.
- `same_query` is false for a module with a pick or a box. `query_copied` may still report such a pair, and then claims only that the texts are the same.
- `query_never_matches` is stated in [section 14](#14-what-verus-proves-about-the-evasion-lints). `join_drops_rows`, `case_folded_compare` and `query_dead_branch` get theorems of the same form: a second left row with one key exists on some trace, the two comparisons agree on every ASCII text, and dropping the branch changes no row.
- A contract that only says "if reported, then" is met by a function that reports nothing. Each of those MUST also have a fixture on which it reports.

#### 6.3 What was tried

On opentide's pinned Verus, with no `assume` and no `external_body`, on small models with the contracts above:

| Verified | Not tried |
|---|---|
| All of section 6.1: `match_path`, `applies`, `merge_overrides`, `resolve_level`, `fails`, `split`, `always_true`, `covered`, and `schedule_gap` with both theorems | All of section 6.2, whose definitions wait for `opentide-semantics` |

With the functions of section 14 the trial has 143 verified items and no error. Sixty planted mistakes were all refused. Among them: a merge that puts new entries first, an override that forgets an earlier `allow = false`, `*` crossing a folder, `advisory` failing a strict run, a comment without a reason, and a schedule one tick short.

**Not proved,** and why: whether a finding is useful (samples, section 4), the lookups in ATT&CK and the rule file (tests), the time a platform reports, the words of a message, and `name_unused`, which reads a syntax tree and claims nothing about rows.

### 7. Documentation

The site gets a section "Lint rules": a list with filters for group, level and platform, and one page per lint. Each page is generated from `lints/pages/`, and its examples run as tests, so a page cannot claim what the lint does not do. Codes that are errors stay in "Diagnostic codes", split by area. `opentide explain`, the editor and the MCP server show the same text.

### 8. Implementation order

1. The catalogue, the settings, the levels and allow comments, with the proofs of 6.1; `lint`, `validate`, the language server and MCP read one resolver. The unknown-table change of section 3.
2. The lints that need no MIR, and RFC 0046's two.
3. The documentation section, starting with the lints of today.
4. On the MIR, as languages lower: reliability first, then the rest, with the proofs of 6.2. The three definitions a page needs from a language's profile come with its lowering: the operators that ignore case, how it asks that a field exists, and which columns hold one value.

The evasion lints are part of step 4, in the order of [section 18](#18-implementation-order-of-the-evasion-lints). Steps 1 to 3 wait for nothing else. Step 4 follows the crates `opentide-semantics` and `opentide-mir`.

### 9. Evasion lints: the 17 classes at a glance

A detection rule can be correct, tested and still easy to walk around. The [Adversarial Detection
Engineering
framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework)
(ADE) sorts the ways into 17 classes. Sections 9 to 19 go through all of them and say, for each, what opentide
reports, how it finds it, and at which level.

- **Each lint is written once, over the detection MIR.** No language has its own copy. A language gets the
  lints when its queries lower.
- **The level says how sure we are.** `error`: the rule cannot work. `warning`: the gap was real in most
  findings we read, and there is something to change. `info`: a question the query cannot answer, for the
  author or their coding agent to think through.
- **Proofs do not replace it.** A proof shows that a query matches its contract. For 8 of the 17 classes the
  contract would have the same gap, and a lint can ask about 7 of those. For the other 9, a proved contract
  can settle the question and silence the lint (section 13).
- **It is linting and nothing else.** No key of the rule model changes, and no ADE id or finding code enters
  a rule's fields.

| ADE | Class | Codes | Highest level |
|---|---|---|---|
| 1-01 | Substring manipulation | `command_text_exact_spacing` | info |
| 1-02 | Normalization asymmetry | `join_keys_cleaned_differently` | info |
| 2-01 | Other method or program | `alternative_missing`, `alternative_to_review` | warning |
| 2-02 | Other version | `alternative_to_review` | info |
| 2-03 | Other location | `alternative_to_review` | info |
| 2-04 | Other file type | `alternative_to_review` | info |
| 3-01 | Process cloning | `program_name_only` | info |
| 3-02 | Aggregation hijacking | `first_seen_key_broad` | info |
| 3-03 | Timing and scheduling | `threshold_in_fixed_bins`, `schedule_gap` | warning |
| 3-04 | Event fragmentation | `one_event_needs_two_programs` | info |
| 3-05 | Lineage spoofing | `parent_process_only` | info |
| 3-06 | Limit saturation | `limit_fillable`, `limit_not_written` | warning |
| 3-07 | Ambient execution context | none | no lint |
| 4-01 | Gate inversion | `exclusion_attacker_controlled`, `exclusion_to_review` | warning |
| 4-02 | Conjunction inversion | `count_has_upper_bound` | info |
| 4-03 | Incorrect expression | `query_never_matches`, `one_event_needs_two_programs`, `privileged_account_excluded` | error |
| 4-04 | Field mismapping and semantics | `kql_unknown_column`, `sigma_unknown_field`, `missing_field_drops_event`, `letter_case_exact` | warning |

A companion page shows every class with its MIR and 85 examples: [Evasion lints for detection
rules](https://claude.ai/artifact/JBzEcf14cbZGPpPmspH5MJ).

These sections and Appendix B were RFC 0044 until 2026-12-24. Section 14 and section 6 each define the types they
need: `Finding` is not the same type in the two.

### 10. How an evasion lint reads the MIR
A lint is a function to findings from a checked module, its profile, the catalogs and what its columns hold.
It MUST NOT read the query text or ask which language it came from. Every lint uses a few shared questions:

- **Does every alert have to pass this?** The position rules of [specs/mir.md](../specs/mir.md).
- **Can anything still pass if these comparisons fail?** Give each chosen test the outcome of a comparison that
  fails: `false`, or `true` when the test is `negated`. Give every other test all three outcomes: true, false
  and unknown. Then ask whether the filter can still be true. This is how the lints on program and parent
  names work. A rule that only excludes names still passes, so it is not reported.
- **Can the attacker make this exclusion true alone?** Give each test on a field they write the outcome
  `true`, and every other test all three. Then ask whether the exclusion always holds.
- **Which field and which functions is this column made of?** Its lineage.

**An exclusion** is a condition that every alert has to get past and that says what must not be there: in the
outermost `all` of such a filter, a `not`, also around a `settle`, or a `negated` test; or the right side of an
`anti` join.

**What a column holds** comes with the module, from the same vendor schema the lowering used: `one` value or
`many`, and its type. A `$` column is `one`, and so is a count, a time or a number that a function returns.
`list` and `set` are `many`. Every other column is unknown. Tests are combined into "no value is left" only on a
`one` column, and by whole-number bounds only when its type is a whole number, a time or a duration. So
`event.type == "start" and event.type == "process"` is not reported on an ECS list, where both can be true.

**The system** of a filter is the one that a test every alert has to pass names, such as
`host.os.type == "windows"`. Otherwise it is the system of the source and of the fields it tests, when they agree.
When neither says, it is unknown, and a lint that is limited to a system stays silent.

A `box` or an `open` value gives no finding by itself, and a lint whose answer depends on one stays silent.
A partly lowered query can therefore miss findings and never invents one.

One exclusion in three languages gives the same test, up to `case` and `missing`:

```text
Kibana KQL   and not user_agent.original: (*Terraform*)
ES|QL        and not user_agent.original like "*Terraform*"
SPL          NOT user_agent.original="*Terraform*"
```

```json
{ "not": { "test": {"field": "user_agent.original"}, "op": "glob", "values": [{"const": "*Terraform*"}],
           "wildcards": "*", "case": "exact", "missing": false } }
```

### 11. The lists

What a query cannot say comes from five lists in opentide's `data/catalogs/robustness/`. Appendix B holds
all of them in full: 3,592 names, each set with a link to its source. A wrong row is fixed there for every
language.

| File | Holds | Size |
|---|---|---|
| `programs.toml` | programs that are one thing under several names, that start each other, or that do the same job | 219 sets, 1,387 names |
| `operations.toml` | audit events with the same effect: AWS, Entra, Azure, Microsoft 365, Google Cloud, Kubernetes, Okta, GitHub, Windows | 107 sets, 591 names |
| `places.toml` | folders, registry keys, file types and addresses that belong together | 42 sets, 494 names |
| `spellings.toml` | the ways to write one option or command: PowerShell's options and aliases, and the options of common tools | 517 forms |
| `fields.toml` | who writes each field: the attacker freely, by renaming, by taking over an account, or not at all | 603 fields |

#### How a set is used

A longer list does not make a better lint. When any member of a set was enough to ask about the others, the
lists spoke about 1,726 of 6,937 public rules, and much of it was noise: a rule on `rundll32.exe` is not a
rule about dumping LSASS. So a set has two columns and a relation.

- **`core`** holds the members a rule on this subject is expected to name. Only a missing `core` member
  gives a finding.
- **`also`** holds every other member we found. The finding lists them, and an agent can ask for them. They
  never cause one.

| Relation | Means | Speaks when the rule names |
|---|---|---|
| `same`, `swap` | one program under several names, or a drop-in replacement | one `core` member |
| `starts` | the first program starts the others, so a rule on the first misses a direct call | the first and none of the others |
| `link` | names that are links on Linux | one `core` member, in a field that holds the executable's path |
| `job` | different programs or calls for one job | at least two members and half of `core`, and at least 60% of the values in that condition belong to the set |

- A set applies only to the operating system or log it names.
- A set marked `warning` gives `alternative_missing`. Every other set gives `alternative_to_review`.
- A condition on the original file name that covers a member counts as naming it.
- A set with `level = "lookup"` never gives a finding. An agent or the editor can ask for it, for example
  "what else downloads a file on Linux?". 57 sets are of this kind, among them the functions of LOLBAS,
  GTFOBins and LOOBins as those projects publish them.

`link` exists because of what Linux logs. On Debian, `sh`, `awk`, `vi` and `nc` point to `dash`, `mawk`,
`vim.basic` and `nc.openbsd`, and the path of the running file is the second name. In a log that holds the
resolved path, a rule that compares it with `/usr/bin/awk` never matches there.

#### How the lists were built, and how complete they are

1. **Imported** where a source is itself complete: PowerShell's option parser and alias table, the
   operations in the AWS SDK, LOLBAS, GTFOBins, LOOBins, and the Sysinternals downloads.
2. **Mined** from 7,024 public rules of Elastic, Sigma, Microsoft Sentinel and Splunk: which values do their
   authors list together? This is the check on the first step. Before it, our sets held 334 of the 546 most
   frequent pairs of program names. It showed us what we had forgotten, such as web servers, AI tools and
   `tshark`, and the sets now hold 488.
3. **Reviewed** one by one, with a source for each set, and measured on the same rules.

| List | Complete against | Not complete because |
|---|---|---|
| PowerShell options and aliases | PowerShell's source at `6460b24` | a profile can define more aliases |
| Sysinternals names | the download site on 2026-12-23 | |
| AWS operations | every AWS name exists in botocore at `c45cfef` | which calls have the same effect is our judgement |
| What a program can do | LOLBAS `38e921b`, GTFOBins `acd5246`, LOOBins `d4363e1` | new entries appear: LOLBAS added 11 in 2025 and 6 so far in 2026 |
| Fields | 96% of the uses in exclusions of Elastic and Sigma rules, 72% of Splunk's, 27% of Sentinel's | most Sentinel and Splunk names are columns the query computes, which the lint follows to their source |
| Jobs, places, options of tools | nothing: there is no complete list of ways to do a job | an attacker can bring a program of their own |

No list can hold what an attacker brings or renames. A finding therefore says "these are known", never
"these are all".

**Keeping them current.** A nightly job compares the imported lists with their sources, repeats the mining,
and opens one pull request with the difference. A person or an agent decides on each new name. A row needs a
source, and a set that people allow more often than they fix moves to `lookup`.

**What a field is.** `fields.toml` gives each field two more columns. `role` says what it holds: a command line,
split arguments, a program's name or path, the parent's, the original file name, the creator, an operation, a
path, an extension, a host or a user. `system` is `windows`, `linux`, `macos` or empty. A list of sources gives
each source its system. Appendix B does not show these columns: they are filled in when the files are written.

**Licences.** LOLBAS, GTFOBins and LOOBins are GPL-3.0. The lists hold only the names of programs and a link
to the project, no commands or descriptions. This needs a licence review before the files ship.

A field missing from `fields.toml` in an exclusion gives `exclusion_to_review`, which says that opentide
does not know who writes it.

### 12. The 17 classes

The names are ADE's, shortened. "Reports" and "Stays silent" name the fixtures each lint starts with. The
query text of each is on the companion page.

#### ADE1-01 Substring manipulation: info

The rule looks for a piece of text, and the attacker writes the same command differently. We ask for a
review when a Windows command-line literal has a space inside it. Windows keeps the text as typed, so a
second space breaks the match and the command still runs.

1. Find a text test on a raw command line that every alert has to pass.
2. Look for a space between two other characters in its value.
3. Stay silent when the same rule also tests the split arguments, or when the platform rebuilds the text
   from them, as Linux agents do.

**Reports:** Suspicious Child Process via Azure VM CustomScript Extension (EQL).
**Stays silent:** Suspicious Windows Powershell Arguments (EQL); Potential CVE-2025-32463 Sudo Chroot
Execution Attempt (EQL); Suspicious PowerShell Download (DLE-2026-00002) (Sigma).

**Limits.** It does not see string building, carets or encodings: every script-text rule would get the same
note. Limited to Windows, it speaks up on 6 of 2,440 Elastic rules. The proofs of RFC 0040 can show one
exact command that slips past, and that is a better finding than a guess.

#### ADE1-02 Normalization asymmetry: info

Two halves of a query clean the same value in different ways, so equal values stop matching. We point at a
join whose two keys come from the same field but went through different functions, and list both.

1. Take each pair of keys in the join.
2. Follow each one back to the field it came from: its lineage.
3. Report when the field is the same and the functions are not.

**Reports:** Account Created and Deleted in Short Timeframe (KQL); Logon followed by a password reset (SPL);
The same mistake in ES|QL (ES|QL).
**Stays silent:** The same rule, as Microsoft ships it today (KQL).

**Limits.** Different is not always wrong: one side may already be clean at the source. That is a question
for the author, so it stays a note.

#### ADE2-01 Other method or program: warning

The rule names one tool, and another tool does the same job. We warn when a rule lists powershell.exe and
never pwsh.exe, because the two are the same shell. For looser pairs, such as wscript and cscript or curl
and wget, we only ask.

1. Collect every program name the query accepts, in any field that holds one.
2. Compare them with the program lists. One name is enough for twins such as powershell.exe and pwsh.exe.
3. For tools that only share a job, ask when the rule already lists two or more of them and most of its list
   is about that job. One name alone says nothing about what the author wants covered.

**Reports:** Windows Script Executing PowerShell (EQL); Symbolic Link to Shadow Copy Created (EQL);
Suspicious Explorer Child Process (EQL); Suspicious Microsoft HTML Application Child Process (EQL).
**Stays silent:** Docker Socket Enumeration (EQL); Csc.EXE Execution Form Potentially Suspicious Parent
(Sigma).

**Limits.** It only knows the names in its lists. Deleting shadow copies through COM instead of vssadmin
leaves no process at all, and no lint on the query can tell you that.

#### ADE2-02 Other version: info

The rule knows one version of an API, a path or a tool, and another version is in use. We ask when a rule
lists an old API call or a versioned path whose newer twin is in our sets.

1. Read the constants compared with an event name or a path.
2. Look them up in the versioned sets: old name, new name, since when.
3. Name the missing twin and link its documentation.

**Reports:** AWS RDS security group changes (DLE-2026-00004) (KQL); Persistence via PowerShell profile (EQL).
**Stays silent:** New access key, by name (SPL).

**Limits.** The names are complete against the AWS SDK. Which calls have the same effect is our judgement,
and new calls keep appearing.

#### ADE2-03 Other location: info

The rule watches one folder or registry key, and the same file works from another. We ask when a rule has
one half of a known pair of places: Program Files and its x86 twin, the machine and user Run keys, the
system and per-user cron folders.

1. Expand each path the query accepts into plain prefixes, so HKLM, HKEY_LOCAL_MACHINE and \REGISTRY\MACHINE
   are the same place.
2. Check whether the paired place is covered by any value.
3. Name the missing one.

**Reports:** Autostart through a Run key (KQL); New cron job (Sigma).
**Stays silent:** Startup or Run Key Registry Modification (EQL); Potential IIS Web Shell File Creation (EQL).

**Limits.** Low yield on a mature catalogue: four path checks hit between one and seven Elastic rules each,
and most of those were fine. It earns its place on new rules.

#### ADE2-04 Other file type: info

The rule lists some file extensions, and the attacker uses the next one. We ask when a list of extensions
has several members of a family and misses one that opens or runs the same way.

1. Collect the extensions a query accepts, from extension fields and from the end of file names.
2. Match them with families: archives, Office files with macros, scripts Windows runs on a double click.
3. Ask only when two or more of a family are present, since one alone is usually on purpose.

**Reports:** Ingress Transfer via Windows BITS (EQL); Sensitive File Access followed by Compression (EQL);
Macro document from the web (SPL).
**Stays silent:** Execution of a Downloaded Windows Script (EQL).

**Limits.** More members is not always better. A disk image or a shortcut may belong to another rule, and
only the author knows.

#### ADE3-01 Process cloning: info

The attacker copies a program, gives the copy a new name, and the rule stops seeing it. We ask when renaming
one program silences the whole rule and the event holds something a rename doesn't change, such as the
original file name on Windows.

1. Let every comparison with a program's name fail, and see whether anything can still pass.
2. Drop it when the program is started by the system, not by the attacker: spoolsv.exe is not renamed.
3. Look up which steadier field this log source has, and name it.

**Reports:** Disable Windows Firewall Rules via Netsh (EQL); Enumerating Domain Trusts via NLTEST.EXE (EQL);
Account Discovery Command via SYSTEM Account (EQL).
**Stays silent:** ETW Trace Evasion Activity (Sigma); Unusual Print Spooler Child Process (EQL); Potential
data transfer with cat (DLE-2026-00011) (EQL).

**Limits.** It would be the loudest note of all, so it is limited to Windows: 184 Elastic rules there,
against 619 on every system. On Linux there is no original name to suggest.

#### ADE3-02 Aggregation hijacking: info

The attacker trains the rule first: one harmless run, and the real one is no longer new. We ask when a
first-seen rule remembers only the host or the user, because any earlier use on that machine then hides the
attack.

1. Find the history the alert is compared with. It has two shapes: an `anti` join whose right side reads the
   same source over an earlier time, and a `group` whose earliest time is compared with the run's start.
   Read its key.
2. Report when it holds only a host or a user and nothing about what was done.
3. Suggest a field the query already tests.

**Reports:** AWS CLI Command with Custom Endpoint URL (Kibana KQL); Microsoft Build Engine Started by a
Script Process (Kibana KQL); Potential Pass-the-Hash (PtH) Attempt (Kibana KQL).
**Stays silent:** AWS EC2 Instance Launched With User Data by Rare User (Kibana KQL); Potential Password
Spraying Attack via SSH (ES|QL).

**Limits.** A threshold that an attacker can stay under is not reported. Every threshold can be stayed
under, and the right number is a decision, not a mistake.

#### ADE3-03 Timing and scheduling: warning

The attacker spreads the work out so that it falls between the rule's time windows. We warn when a threshold
counts inside fixed clock bins, where a burst across the edge is split in two, and when the look-back is too
short to hold the query's own window.

1. Find a group whose key is a time rounded down.
2. Check that a filter after it, or the alert's own trigger, compares a count with a minimum of 2 or more.
3. For the schedule, compare its interval with its look-back and the query's own window.

**Reports:** Potential Password Spraying Attack via SSH (ES|QL); AWS Discovery API Calls via CLI from a
Single Resource (ES|QL); Privileged Accounts Brute Force (ES|QL); Password spray, from the Sentinel
repository (KQL); Runs hourly, looks back one hour (Rule file).
**Stays silent:** Outlook opened through COM (DLE-2026-00009) (EQL).

**Limits.** We say nothing about sequences with a short maxspan. 160 of Elastic's 198 allow a minute or
less, any of them can be outwaited, and the right length depends on what the steps are.

#### ADE3-04 Event fragmentation: info

The rule wants the names of two programs in one event, but a pipe starts them as two events. We ask when one
event has to name two programs that normally run side by side, and suggest a sequence or an “or”.

1. Collect the words every alert needs in one command line.
2. Report when two of them are different known programs.
3. Stay silent when the process itself is a shell, since its own command line holds the whole pipe.

**Reports:** LSASS process reconnaissance (Sigma); Archive, then upload (SPL).
**Stays silent:** The same, asked of the shell (EQL); Web Server Spawned via Python (EQL).

**Limits.** It never fired on 2,440 Elastic rules. We keep it because the mistake is easy to make in a first
draft, and the note costs nothing until then.

#### ADE3-05 Lineage spoofing: info

On Windows a program can name any process as its parent, and the log believes it. We ask when a Windows rule
stops working once the parent is false, so the author knows what the rule rests on.

1. Let every comparison with a parent field fail, and see whether anything can still pass.
2. Report only on Windows sources, where one documented call sets the parent.
3. Suggest a creator field when the source has one.

**Reports:** Conhost Spawned By Suspicious Parent Process (EQL); Unusual Parent Process for cmd.exe (EQL);
Bypass UAC via Event Viewer (EQL).
**Stays silent:** Potential Privacy Control Bypass via TCCDB Modification (EQL); Outlook opened through COM
(DLE-2026-00009) (EQL).

**Limits.** Usually the parent is the whole point of the rule and there is nothing to fix. 94 Windows rules
at Elastic would get this note, so it is one line and never fails a build.

#### ADE3-06 Limit saturation: warning

A join or a group keeps only so many rows. The attacker floods it, and their own row is the one dropped. We
warn when the proofs of RFC 0040 show that one sender can fill a limit. Until then, and wherever they can't
tell, we note a cut the query never mentions.

1. Read the limits on joins, subsearches and groups.
2. Every limit in the MIR says where it came from: the rule, a default, or the engine.
3. Report the ones the author did not write, with the number. A cut that only limits the result, with nothing but
   renaming and output after it, is not reported.

**Reports:** Rundll32 with no arguments and network traffic (SPL); Registry queries by reg.exe, from a
CrowdStrike sample (CQL); Failed logons, from a CrowdStrike sample (CQL); The same hunt, traffic outside
(SPL).
**Stays silent:** Sensors in reduced functionality (CQL).

**Limits.** A limit that only trims the output is not the problem here. ES|QL's 1,000 result rows are one, and the
note would sit on every ES|QL rule.

#### ADE3-07 Ambient execution context: no lint

The option the rule looks for sits in a config file or an environment variable, so the command line never
shows it. Nothing in the query. A lint would have to say “you read a command line” on every command-line
rule. This belongs in the instructions for your coding agent, as a question to ask when it writes the rule.

1. There is no pattern to look for: the query is right about the event it reads.
2. ADE itself says the class is not settled.
3. What helps is a second rule on the effect: the connection, or the file.

**Examples:** Upload with curl (Sigma); Node.js with code injected by a variable (EQL); What to write next
to it (KQL).

**Limits.** If log sources start to record the environment, a lint could ask for that field by name.

#### ADE4-01 Gate inversion: warning

The rule has an exclusion, and the attacker can make it true. We warn when an exclusion rests only on text
or a path that the attacker writes. When it rests on a program's name, or on a field we can't place, we ask.

1. Take each exclusion that every alert has to get past.
2. Ask who writes the values it tests, from a catalog of fields.
3. Report when a combination the attacker controls is enough. One steady field in the same exclusion is
   enough to stay silent.

**Reports:** AWS EC2 Encryption Disabled (Kibana KQL); AWS RDS DB Snapshot Created (Kibana KQL); Ingress
Transfer via Windows BITS (EQL); Remote File Download via PowerShell (EQL); Potential Linux Tunneling and/or
Port Forwarding via SSH Option (EQL); At Job Created or Modified (EQL); Suspicious Lsass Process Access
(EQL); Creation of Hidden Shared Object File (EQL).
**Stays silent:** At Job Created or Modified (EQL).

**Limits.** For 8 of the 20 true findings we read, the event had no better field. The author can only accept
the gap. Exclusions on a parent or a single argument stay out: 256 rules have one, and using it takes
another trick first.

#### ADE4-02 Conjunction inversion: info

Every alert needs one more condition to hold, and the attacker can break it by adding noise. We ask when a
rule drops results whose count is too high, because the attacker can always add one more event.

1. Follow the tested column back to a count, a list or a set.
2. Report a condition that needs it to stay at or below a number.
3. Skip times and durations, which more events don't push the same way. Exclusions on raw fields are 4-01.

**Reports:** GKE Endpoint Permission Enumeration (ES|QL); GKE Anonymous Endpoint Permission Enumeration
(ES|QL); Web Server Potential Command Injection Request (ES|QL); Rare Connection to WebDAV Target (ES|QL).
**Stays silent:** Privileged Accounts Brute Force (ES|QL).

**Limits.** Rarity rules need an upper bound to work at all. 50 of Elastic's 279 ES|QL rules that group have
one, and we have not yet judged a sample, so this stays a question.

#### ADE4-03 Incorrect expression: error

The logic is wrong before any attacker arrives: an “and” that should be an “or”, or a condition nothing can
meet. We report an error when no event can ever match. We ask when the logic is possible but unlikely, or
when it leaves out the most powerful accounts.

1. Combine the tests every alert has to pass on one field, and see whether any value is left.
2. Only where the column holds one value (section 10). A list can equal two things at once.
3. Report the error only when no alert is possible at all. A rule that alerts when nothing arrives, such as a
   missing heartbeat, can alert without a row.
4. Ask about an exclusion that tests a user field for an account of the list (`root`, `SYSTEM`, `S-1-5-18`,
   `Administrator`) or for a pattern such as `*admin*`.
5. The prover of RFC 0040 later finds the harder cases, with the same code.

**Reports:** Logon success and failure (KQL); A filter that empties the rule (SPL); Exact match on mixed
case (ES|QL); Suspicious shell script download (DLE-2026-00016) (KQL); PowerShell Suspicious Script with
Screenshot Capabilities (Kibana KQL); Security Software Discovery via Grep (EQL).

**Limits.** We found no plain contradiction in 2,440 published rules. It is a mistake of drafts, and the one
finding that should stop a merge.

#### ADE4-04 Field mismapping and semantics: warning

The field has another name, isn't filled, or doesn't mean what the author thought. No error, no alerts.
opentide already checks field names against each platform's schema. We add two notes: a “not equal” that
also drops events without the field, and an exact-case match on a Windows name.

1. Every test in the MIR says what happens when the field is missing. Report a negative test that then drops
   the event.
2. Skip it when the query checks the field is there.
3. Every text test says how it treats letter case. Report exact on a Windows path or program.

**Reports:** A Sigma field with the wrong capital (Sigma); A column from another table (KQL); AWS Access
Token Used from Multiple Addresses (ES|QL); Potential REMCOS Trojan Execution (EQL).
**Stays silent:** GKE Endpoint Permission Enumeration (ES|QL); The same exclusion in Splunk (SPL).

**Limits.** Both notes were right to act on in only 4 of the 20 we read, because the field is often always
there. They stay notes, one line each. Where a platform's own code reports the same test, such as
`eql_case_sensitive`, ours is silent.

### 13. Evasion lints and proofs

RFC 0040 will prove that a query does what its contract says. That does not make these lints obsolete, for
one reason: a proof compares the query with the contract, and the contract can have the same gap.

```text
spec      download(e): e is Process && e.process.name == "powershell.exe" && ...
ensures   exact(download)
```

A query for `powershell.exe` is proved against this, on every trace. An attacker who runs `pwsh.exe` passes
both. The 17 classes fall into three groups:

| Group | Classes | What a proof does |
|---|---|---|
| A proof settles it | 1-02, 3-03, 3-04, 3-06, 4-02, 4-03, 4-04 | The fault is in the query. Any contract that describes the behaviour is refuted, with a trace that shows the miss |
| A proof settles it if asked | 1-01, 3-01 | The contract has to name the evasion, with `robust_to(...)` |
| A proof cannot know | 2-01, 2-02, 2-03, 2-04, 3-02, 3-05, 3-07, 4-01 | The answer is not in the query or the contract: which programs do the same job, who writes a field, what an event leaves out |

Two of the three measured warnings, exclusions the attacker controls and `pwsh.exe`, are in the last group.
So is 3-07, which neither a proof nor a lint can see.

So the two work together, under four rules:

1. **Lints read the contract too.** RFC 0040 lowers a contract's behaviours to the MIR. The lints MUST run
   on them as on a query, and point at the formula. This costs nothing extra to build.
2. **A proof silences the lint it settles.** When an obligation that answers a finding is `proved` or `refuted`
   at trust level `certified`, with no assumption, on that block and for every tenant of it, the finding is not
   reported. A refuted one is reported by the prover, with its trace, and the lint adds nothing.
3. **Anything less changes nothing.** `bounded`, `unknown` and `depends` leave the finding in place, also when
   they are `certified`. So does a proof that assumes something.
4. **A lint points at the missing question.** On a rule with a contract, `program_name_only` and
   `command_text_exact_spacing` give the `robust_to` obligation to add.

| Settled by | Codes |
|---|---|
| an `exact` or `catches` obligation of the block | `join_keys_cleaned_differently`, `threshold_in_fixed_bins`, `one_event_needs_two_programs`, `limit_fillable`, `limit_not_written`, `count_has_upper_bound`, `query_never_matches`, `missing_field_drops_event`, `letter_case_exact` |
| `robust_to(whitespace)` on the finding's field | `command_text_exact_spacing` |
| `robust_to(rename(...))` of the finding's field | `program_name_only` |
| nothing | every other code. `schedule_gap` is arithmetic and already exact |

| ADE | With a contract |
|---|---|
| 1-01 | A contract settles it only when it asks: `exact(B).robust_to(whitespace)`. The proof then finds a command that slips past, or shows there is none of that kind. |
| 1-02 | If the contract says the two events share a user, keys cleaned differently refute it, with a pair of events that should have joined. |
| 2-01 | A contract that names only `powershell.exe` is proved, gap included. The lint reads the contract as well, and asks the same question there. |
| 2-02 | The contract names the same old call as the query, so the two agree. Only the catalog knows there is a newer one. |
| 2-03 | A proof can cover two spellings of one path. It can't know that a second folder does the same job. |
| 2-04 | The contract lists the same extensions as the query, so the proof has nothing to object to. |
| 3-01 | A contract settles it only when it asks: `exact(B).robust_to(rename(process.executable))`. The note suggests that line on a rule that has a contract without it. |
| 3-02 | If the contract also says "first time on this host", an attacker who trained the rule is outside it, and the proof passes. |
| 3-03 | A burst across the edge of a bin refutes the contract, with the times. The strict form, `exact(B).strict()`, covers the schedule too. |
| 3-04 | A contract that describes the two processes refutes a query that wants both names in one event. |
| 3-05 | A proof takes the event as it was logged. It can't know that the parent in it was made up. |
| 3-06 | This is a proof's work from the start: whether one sender can fill the limit is what `limit_fillable` decides. |
| 3-07 | The event doesn't hold the option, so neither a proof nor a lint can see it. |
| 4-01 | The contract records the exclusion as a false positive, and the proof checks that it removes nothing else. Who can write the value is not in it. |
| 4-02 | A contract with no upper bound refutes a query that has one, with a count just above it. |
| 4-03 | Every contract gets a check that its behaviour can happen, and a query that never alerts misses all of it. Leaving out administrators stays a question for the lint. |
| 4-04 | A missing field or another letter case refutes the contract, with the event that was dropped. Unknown field names stay with today's checks. |

For a rule with no contract, the lints are all there is. Contracts are optional, arrive rule by rule, and
come later than the MIR. The lints also answer while the author types, and need no contract to start from.

The build cost is small because most of it is shared. The MIR, its semantics, lineage and position exist for
the proofs anyway. What the lints add is the shared questions of section 10, the lists and one short pass per
code.

### 14. What Verus proves about the evasion lints

A lint that is wrong costs trust: an `error` on a working rule blocks a release, and a false "nothing can
pass this" sends an agent to change a good query. The evasion lints and those of RFC 0040's section 12
go in one new crate, `opentide-lint`, above `opentide-mir` and below `opentide-analysis`. It uses `opentide-check`
for the verdict of a proof. It is proved in
full, under the rules of RFC 0040's section 16.

What a finding **claims** is proved. Whether it is **worth having** is not something a prover can say.

| Proved | Theorem |
|---|---|
| Can anything still pass? | If the answer is no, then for every row on which the chosen tests have the supposed outcomes, the filter is not true. The outcomes are the MIR's three: true, false, unknown |
| Can the attacker hide? | If the answer is yes, the exclusion is true on every such row, whatever the other tests give |
| `query_never_matches` | Reported only if no logs at all raise an alert. It is the one `error`, so it needs the strongest claim |
| Position and lineage | A condition said to stand before every alert does. A column's sources are all of its sources. Both are proved in `opentide-mir` and used here |
| Boxes and open values | They are unknown to every question, so no finding rests on what one of them does |
| Places | A finding's span is a span of the module, and lies inside the query |
| Allow comments | A comment removes findings of its own code at its own place, and no other (section 6) |
| Proofs before lints | A finding is dropped for a proof exactly when rule 2 of section 13 says so |
| Every function | Ends, never panics, and gives the same findings in the same order for the same module, profile, catalogs and columns |

| Not proved | Held by |
|---|---|
| The rows of the catalogs | a source per row, review, and fixtures |
| Levels, and whether a finding is useful | reading samples (section 15) |
| Messages | fixtures, by code and place and never by wording |
| Reading the catalogs and `lint.toml` | tests: the code lives in `opentide-analysis` and hands over plain tables |
| That the MIR says what the query means | the proofs of the lowerings (RFC 0040, section 16) |

A lint whose claim is a shape and not a fact about rows, such as a group keyed on a rounded time, has a
smaller theorem: the shape it reports is in the module. Showing that the shape loses an attack is the
prover's work.

**The contracts.** `Filter` is the shape of a condition: a test, `not`, `settle`, `all` or `any`. `row` gives each
test its outcome, and `may` says which outcomes each test can have under the lint's assumption, for example "every
field the attacker writes is as they like".

```rust
pub enum Outcome { False, Unknown, True }
pub enum Filter { Test(usize), Not(Box<Filter>), Settle(Box<Filter>), All(Vec<Filter>), Any(Vec<Filter>) }
pub struct May { pub f: bool, pub u: bool, pub t: bool }

/// The outcomes the filter can have, read off its shape.
pub open spec fn possible(p: Filter, may: Seq<May>) -> May decreases p, 0int {
    match p {
        Filter::Test(i) => if i < may.len() { may[i as int] } else { every() },
        Filter::Not(q) => may_not(possible(*q, may)),
        Filter::Settle(q) => may_settle(possible(*q, may)),                 // unknown becomes false
        Filter::All(v) => possible_all(v, v@.len() as int, may),            // folds may_and, from true
        Filter::Any(v) => possible_any(v, v@.len() as int, may),            // folds may_or, from false
    }
}
/// An outcome of the pair is possible when some outcome of each side gives it.
pub open spec fn may_and(a: May, b: May) -> May {
    May { f: a.f && some(b) || b.f && some(a), u: a.u && (b.u || b.t) || b.u && a.t, t: a.t && b.t }
}
pub open spec fn may_or(a: May, b: May) -> May { may_not(may_and(may_not(a), may_not(b))) }

pub fn outcomes(p: &Filter, may: &Vec<May>) -> (r: May)
    ensures r == possible(*p, may@);

/// `possible` leaves nothing out. `eval` is the MIR's three-valued logic.
pub proof fn nothing_left_out(p: Filter, may: Seq<May>, row: spec_fn(int) -> Outcome)
    requires agrees(row, may), ensures has(possible(p, may), eval(p, row));

/// query_dead_branch, program_name_only, parent_process_only.
pub fn nothing_passes(p: &Filter, may: &Vec<May>) -> (r: bool)
    ensures r == !possible(*p, may@).t,
        r ==> forall|row: spec_fn(int) -> Outcome| agrees(row, may@) ==> !(eval(*p, row) is True);

/// exclusion_attacker_controlled, exclusion_to_review: the exclusion holds, whatever the other tests give.
pub fn always_holds(p: &Filter, may: &Vec<May>) -> (r: bool)
    ensures r == (!possible(*p, may@).f && !possible(*p, may@).u),
        r ==> forall|row: spec_fn(int) -> Outcome| agrees(row, may@) ==> eval(*p, row) is True;

/// The bounds on one column that holds one whole number leave no value.
pub fn no_value(lo: &Vec<i64>, hi: &Vec<i64>) -> (r: bool)
    ensures r <==> !exists|x: int| passes(x, lo@, hi@);

/// alternative_missing: members of a set's `core` that the rule leaves out, and only when it lists another one.
pub fn missing(core: &Vec<NameId>, listed: &Vec<NameId>) -> (r: Vec<NameId>)
    ensures
        forall|i: int| 0 <= i < r.len() ==> core@.contains(r[i]) && !lists(listed@, r[i]),
        r.len() > 0 ==> exists|j: int| 0 <= j < core.len() && lists(listed@, core[j]),
        (exists|j: int| 0 <= j < core.len() && lists(listed@, core[j]))
            ==> forall|j: int| 0 <= j < core.len() && !lists(listed@, core[j]) ==> r@.contains(core[j]);

/// threshold_in_fixed_bins: n - 1 events on each side of an edge reach the threshold n in no bin.
pub proof fn burst_unseen(n: int, w: int)
    requires n >= 2, w >= 2,
    ensures forall|k: int| counted(n, k, w) < n;
```

**A finding and a proof.** `Asks` is what an obligation is about, and `Settles` is a code's row in the table of
section 13.

```rust
pub enum Trust { Certified, Checked, Unchecked }
pub enum Ruling { Proved, Refuted, Depends, Bounded, Unknown }
pub enum Asks { Misses, Robust { change: u32, field: u32 }, Other }
pub enum Settles { Misses, Robust(u32), Never }
pub struct Finding { pub code: u32, pub block: u32, pub tenants: Vec<u32>, pub place: u32, pub field: u32, pub settles: Settles }
pub struct Verdict { pub block: u32, pub tenant: u32, pub asks: Asks, pub outcome: Ruling, pub trust: Trust, pub assumes: u32 }

pub open spec fn answers(a: Asks, f: Finding) -> bool {
    match f.settles {
        Settles::Misses => a == Asks::Misses,
        Settles::Robust(change) => a == Asks::Robust { change, field: f.field },
        Settles::Never => false,
    }
}
pub open spec fn closes(v: Verdict, f: Finding, tenant: u32) -> bool {
    v.trust == Trust::Certified && (v.outcome == Ruling::Proved || v.outcome == Ruling::Refuted) && v.assumes == 0
        && v.block == f.block && v.tenant == tenant && answers(v.asks, f)
}
pub open spec fn closed_for(f: Finding, vs: Seq<Verdict>, tenant: u32) -> bool {
    exists|i: int| 0 <= i < vs.len() && closes(vs[i], f, tenant)
}
pub open spec fn is_settled(f: Finding, vs: Seq<Verdict>) -> bool {
    f.tenants.len() > 0 && forall|t: int| 0 <= t < f.tenants.len() ==> closed_for(f, vs, f.tenants[t])
}
pub fn settled(f: &Finding, vs: &Vec<Verdict>) -> (r: bool)
    ensures r == is_settled(*f, vs@);

/// The findings that no proof settles, in the order they had.
pub open spec fn left(fs: Seq<Finding>, vs: Seq<Verdict>) -> Seq<Finding> decreases fs.len() {
    if fs.len() == 0 { Seq::empty() } else {
        let r = left(fs.drop_last(), vs);
        if is_settled(fs.last(), vs) { r } else { r.push(fs.last()) }
    }
}
pub fn unsettled<'a>(fs: &'a Vec<Finding>, vs: &Vec<Verdict>) -> (r: Vec<&'a Finding>)
    ensures r@.map_values(|f: &'a Finding| *f) == left(fs@, vs@);
```

**On the MIR.** `well_formed`, `admits`, `runs`, `rows` and `meaning` are RFC 0045's, in `opentide-semantics`.
Each claim is for every environment that `admits` allows.

```rust
/// query_never_matches: no logs raise an alert.
pub fn never_alerts(m: &Module, cols: &Columns) -> (r: bool)
    requires well_formed(m@),
    ensures r ==> forall|t: Trace, e: Env| admits(m@, e) && fits(t, cols@) ==> meaning(m@, t, e).len() == 0;

/// limit_fillable: one sender adds events, after which no choice of the engine keeps row `v`, which still reaches the limit.
pub proof fn filled(m: Module, at: Place, t: Trace, e: Env, k: int, v: Tuple, sender: Value) -> (more: Trace)
    requires well_formed(m), reported(m, at), admits(m, e), may_keep(m, at, t, e, k, v),
    ensures adds(t, more), sent_by(t, more, sender), reaches(m, at, more, e, k, v), !may_keep(m, at, more, e, k, v);

/// The whole pass, in the order of the catalogue and then of the module.
pub fn evasion(m: &Module, p: &Profile, c: &Catalogs, cols: &Columns) -> (r: Vec<Finding>)
    requires well_formed(m@), well_formed_catalogs(*c),
    ensures r@ == findings(m@, *p, *c, cols@), forall|i: int| 0 <= i < r.len() ==> is_node(m@, r[i].place);
```

- `fits` says that the logs hold in each column what section 10 took it to hold.
- `reported` holds only when the limit is a known number that cuts, the sender's rows can enter the group of `v`,
  and they can come before `v` in the order. A limit without an order is `limit_not_written`'s: the engine may drop
  the row, and nobody can show that it must.
- `findings` is the spec function that lists, code by code, what section 12 describes. It is the normative reading of
  section 12, so a reviewer compares one page of specification with it, not the code. The other `info` lints report a
  shape and get no theorem beyond `evasion`'s.
- A contract that only says "if reported, then" is met by a function that reports nothing. Each of those MUST also
  have a fixture on which it reports.

Allow comments and levels are proved once for all lints, in [section 6](#6-what-verus-proves).

**Tried** on opentide's pinned Verus, with no `assume` or `external_body`:

| Verified | Verified on a small model only | Not tried |
|---|---|---|
| `outcomes`, `nothing_left_out`, `nothing_passes`, `always_holds`, `no_value`, `missing`, `burst_unseen`, `settled`, `unsettled` | `filled`, on a limit over a list of rows; the order of `evasion`, with two lints | `never_alerts`, and `filled` and `evasion` on the MIR |

The planted mistakes were all refused, among them a missing field treated as false, a `bounded` proof that silences a
finding, one tenant's proof used for another, and a name the rule already lists. With the functions of section 6, the
trial has 143 verified items and 60 mistakes refused.

`outcomes` treats two tests as independent, also when they read one field. It may then allow an outcome that cannot
happen. That can only lose a finding, never add one, which is the side to be wrong on.

### 15. Levels of the evasion lints

Every evasion lint is in the group `evasion`, so a
team can move all of them at once, or one, or only on some rules:

```toml
# .opentide/configurations/lint.toml
[codes]
program_name_only = "off"

[[overrides]]
name = "critical-rules"
conditions = { severity = ["Critical"] }
codes = { evasion = "warning" }
```

A code starts as a `warning` only when at least 20 random findings on public rules have been read, at least
80% were real, and its message says what to change. Every other new code here starts as `info`. `error` is for a
rule that cannot work. `--strict` does not fail on `advisory` or `info`.

An `info` message asks one question and names the place. For a coding agent, the finding's `assumes` carries
what the lint assumed, such as "`user_agent.original` is written by the caller", so the agent can check that
before it changes the rule or allows the finding.

### 16. Allowing an evasion finding

A finding that has been reviewed is allowed with the comment of [specs/linting.md](../specs/linting.md), on the line it points at or on the key that
holds the query. The reason is required:

```yaml
query: |  # opentide:allow exclusion_attacker_controlled -- only the Terraform role can call this API
  event.action: "DisableEbsEncryptionByDefault" and not user_agent.original: (*Terraform*)
```

The rule model is untouched. Authors can still describe a gap in `fidelity.blind_spots` in their own words.
The lints neither read nor write it.

### 17. Fixtures of the evasion lints

`fixtures/evasion/` holds one file per example of section 12: the module, the catalogs' rows it needs, and
the findings expected, an empty list included. ADE's published examples are among them. The same query in
two languages MUST give the same codes, unless the languages mean different things by it.

### 18. Implementation order of the evasion lints

1. `opentide-lint` with the shared questions of section 10, proved from its first commit, and the lists of
   Appendix B. The fixtures are hand-written modules. This needs only `opentide-semantics` and `opentide-mir`.
2. The three warnings with evidence, on the first language that lowers.
3. The notes, each with a sample read before it is considered for `warning`.
4. Each further language as it lowers. The lints do not change. The prototype's results on the public rules
   are the list to compare with.
5. What needs RFC 0040's prover: `limit_fillable`, the harder contradictions, and commands that slip past a
   text test.
6. When contracts arrive: the lints on their behaviours, and the rules of section 13 for dropping a finding.

Filters are enough for most of section 12, so lowering filters first in the most used languages brings the
lints forward.

### 19. Security and confidentiality

A finding explains how to evade a rule. It MUST NOT be sent anywhere the rule itself is not. In CI it
appears in the job's log and annotations, which a public repository shows to everyone, as it does the rule.

## Drawbacks

- Ninety-six codes, each with a level, is a lot to know. Groups and defaults are there so that most teams never open the file.
- A finding can be accepted with a poor reason. The reason is in the diff, where a reviewer sees it.
- Proving the lints on the MIR costs more than writing them, and holds only as far as the lowering is right.

Of the evasion lints:

- **Nothing works until a language lowers.** Reading the syntax trees would bring a few lints sooner, at the
  price of code for each language that the MIR then makes useless.
- **Some notes have no fix.** For 8 of the 20 real exclusion findings, the event held no better field. The
  allow comment is the only answer there.
- **The lists need care.** They age, and someone has to review each night's difference. Whether an attacker
  controls a value depends on the attack. The lists take the common case.
- **Silence can be misread as safety.** The documentation and the summary of `opentide lint` have to say it
  is not.

## Alternatives

- **Keep three levels and stop using `--strict` in pipelines.** Then nothing blocks, and a team that wants tests enforced has no way to say so.
- **A code setting always beats a group setting.** It protects an `off` in `[codes]`, and it adds a second rule to the one order that `backtest.toml` has. `--plan` shows where a level came from.
- **Accept findings in a central file.** The reason would be far from the rule, and would go stale when the rule moves.
- **Read `lint.toml` from the base branch in CI,** as the backtest does. A pull request that tightens a lint and fixes the rules would then be judged by the old file, and one that changes the filename style could never pass.
- **Test the settings and prove nothing.** The trial found a mistake in the schedule's arithmetic itself, of a kind that examples rarely hit.

For the evasion lints:

- **Read the syntax trees, through a small table of conditions each language fills in.** The prototype works
  this way. It duplicates what lowering does, and cannot see lineage, limits or missing fields without
  growing into a second MIR.
- **Record findings in the rule, as codes under `fidelity.blind_spots`.** It ties the rule model to the
  names of our lints, and a rule would change when a code is renamed.
- **Drop everything that is not a warning.** It keeps the output short, and hides questions a coding agent
  can answer well.
- **Let a language model name the alternatives for each rule.** It gives a different list each time and
  cannot be measured. It is a good way to propose rows, which are then reviewed and sourced.
- **One code per ADE class.** The classes overlap: the exclusion in *Ingress Transfer via Windows BITS*
  falls under three. A code per fault gives one finding with one fix, and its documentation names the
  classes.
- **Wait for the prover and build no lints.** It would leave every rule without a contract unchecked, and
  the 7 classes only a lint can raise unasked.
- **Leave the lint code unproved.** Its core is small, has an exact meaning in the MIR, and fails in ways
  that look right. Those are the reasons opentide proves code elsewhere.
- **Have a language model review each rule.** It can use these findings, and it is not repeatable enough to
  replace them.

## Unresolved questions

1. Which default delay should `schedule_gap` assume for a source that declares none? This RFC says zero, which misses real gaps and invents none.
2. Should `false_positives_empty` be `advisory` on High and Critical rules by default? More than half of public rules would get it.

## Evidence for the evasion lints

The prototype is scratch code over the syntax trees of opentide's parsers and is not part of opentide.
Nothing ran on a tenant.

| Finding | Rules, of 2,440 | Read, worth fixing or recording | Level |
|---|---|---|---|
| Exclusion on text or a path the attacker writes | 212 | 20 of 25 | warning |
| `powershell.exe` without `pwsh.exe` | 43 | 19 of 20 | warning |
| Threshold in fixed time bins | 53 | 17 of 20 | warning |
| Exclusion on a program's name | 73 | 21 of 25 | info: often no better field |
| First-seen key too broad | 16 | 6 of 16 | info |
| Privileged account excluded | 50 | 4 of 20 | info |
| `!=` drops events without the field (ES\|QL) | 43 | 4 of 20 | info |
| Exact letter case on Windows | 27 | 4 of 20 | info |
| Rests on a program's name, Windows | 184 | not read | info |
| Rests on the parent, Windows | 94 | not read | info |
| Count with an upper bound (ES\|QL) | 50 | not read | info |
| A missing twin, from the lists | see below | 31 of 40 | info |
| A missing member of a job, from the lists | see below | 29 of 40 | info |
| Windows command text with an inner space | 6 | not read | info |
| Two programs in one event | 0 | none to read | info |
| A plain contradiction | 0 | none to read | error |

- The lists ran over 7,024 rules of Elastic, Sigma, Sentinel and Splunk that compare a program, operation,
  path or key. Without PowerShell, they speak about 353 rules (5%): 115 findings on jobs and 291 on twins.
  The samples were read before the last members were added.
- The rules of the other rows are Elastic's prebuilt package 9.6.6: 1,127 EQL, 863 Kibana KQL, 450 ES\|QL.
  They hold no SPL or CQL, so `limit_not_written` has no count, and `join_keys_cleaned_differently` was not
  measured.
- An earlier form of the spacing lint, without the limit to Windows and to inner spaces, hit 48 rules and
  was right in 7 of 20. Its misses led to both limits.
- One reader (Claude) judged all samples from the rule text. With 20 to 25 findings each, a true share can
  be some 15 points away.
- Samples were random over findings, and one rule can appear more than once.

## References

- [specs/linting.md](../specs/linting.md), [lints/catalogue.toml](../lints/catalogue.toml) and [lints/pages/](../lints/pages)
- [Microsoft: scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [Kusto best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices), [Kusto join](https://learn.microsoft.com/en-us/kusto/query/join-operator)
- [Google: YARA-L best practices](https://docs.cloud.google.com/chronicle/docs/detection/yara-l-best-practices)
- [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid)

- [Adversarial Detection Engineering
  framework](https://github.com/Adversarial-Detection-Engineering/Adversarial-Detection-Engineering-Framework),
  Nikolas Bielski and Daniel Koifman, MIT licence, read at commit `af5eb64` (2026-12-16)
- [Elastic prebuilt detection rules](https://github.com/elastic/detection-rules), Elastic License 2.0
- [RFC 0045](0045-detection-mir.md) and [specs/mir.md](../specs/mir.md): predicates, open values, lineage
  and position
- [RFC 0040](0040-query-contracts.md), sections 5, 11, 12 and 16
- [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS),
  [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io) and
  [LOOBins](https://github.com/infosecB/LOOBins), GPL-3.0
- [PowerShell](https://github.com/PowerShell/PowerShell), MIT, and
  [botocore](https://github.com/boto/botocore), Apache-2.0
- [SigmaHQ rules](https://github.com/SigmaHQ/sigma), [Splunk security
  content](https://github.com/splunk/security_content) and [Microsoft
  Sentinel](https://github.com/Azure/Azure-Sentinel), read for the names their rules list together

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

## Appendix B: The lists in full

A set is written as its `core`, then what else is known. The number is how many members a rule must name
before the lint speaks. "Look up" marks a set that never gives a finding.

### B.1 Programs

| Set | System | When | Core | Also known |
|---|---|---|---|---|
| [PowerShell 5 and PowerShell 7](https://learn.microsoft.com/powershell/scripting/whats-new/migrating-from-windows-powershell-51-to-powershell-7). PowerShell 7 reports pwsh.dll as its original file name. ISE is the editor | Windows | swap, warning, 1 | `powershell.exe` `pwsh.exe` | `powershell_ise.exe` `pwsh.dll` |
| [Windows Script Host, with and without a window](https://learn.microsoft.com/windows-server/administration/windows-commands/cscript) | Windows | same, 1 | `wscript.exe` `cscript.exe` | none |
| [net and the program it starts](https://learn.microsoft.com/troubleshoot/windows-server/networking/net-commands-on-operating-systems). net.exe starts net1.exe for most commands, and net1.exe can be called alone | Windows | starts, 1 | `net.exe` `net1.exe` | none |
| [Python on Windows](https://docs.python.org/3/using/windows.html) | Windows | same, 1 | `python.exe` `pythonw.exe` | `python3.exe` `py.exe` `pyw.exe` |
| [Python](https://docs.python.org/3/using/unix.html). A pattern such as python* covers them all | Linux | link, 1 | `python` `python3` | `python2` `python2.7` `python3.8` `python3.9` `python3.10` `python3.11` `python3.12` `python3.13` `python3.14` `pypy` `pypy3` |
| [Java, with and without a console](https://docs.oracle.com/en/java/javase/21/docs/specs/man/java.html) | Windows | same, 1 | `java.exe` `javaw.exe` | `javaws.exe` |
| [Node.js](https://packages.debian.org/stable/nodejs). Debian installs both names | Linux | Look up | `node` `nodejs` | none |
| [JavaScript runtimes](https://bun.sh/docs) | any system | job, 2 | `node` `bun` `deno` | `nodejs` `node.exe` `bun.exe` `deno.exe` |
| [App-V injector](https://lolbas-project.github.io/lolbas/Binaries/Mavinject/) | Windows | same, 1 | `mavinject.exe` `mavinject32.exe` `mavinject64.exe` | none |
| [7-Zip](https://7-zip.org/download.html) | Windows | same, 1 | `7z.exe` `7za.exe` `7zr.exe` | `7zg.exe` `7zfm.exe` |
| [7-Zip](https://7-zip.org/download.html) | Linux | same, 1 | `7z` `7za` `7zr` | `7zz` `p7zip` |
| [RAR](https://www.win-rar.com/) | Windows | job, 2 | `rar.exe` `winrar.exe` | none |
| [Netcat on Windows](https://nmap.org/ncat/) | Windows | swap, 1 | `nc.exe` `ncat.exe` | `nc64.exe` `netcat.exe` |
| [Netcat](https://gtfobins.github.io/gtfobins/nc/) | Linux | swap, 1 | `nc` `ncat` `netcat` | `nc.traditional` `nc.openbsd` `netcat.traditional` `netcat.openbsd` `socat` `socat2` `busybox` |
| [Unix shells](https://gtfobins.github.io/#+shell). A list of shells that leaves out one the system has | Linux | Look up | `sh` `bash` `dash` `zsh` `ksh` | `ash` `mksh` `csh` `tcsh` `fish` `rbash` `busybox` |
| [macOS shells](https://support.apple.com/102360). macOS ships these seven | macOS | Look up | `sh` `bash` `zsh` | `dash` `ksh` `csh` `tcsh` |
| [vi and its family](https://wiki.debian.org/DebianAlternatives). vi and vim point to vim.basic or vim.tiny on Debian | Linux | link, 1 | `vi` `vim` | `vim.basic` `vim.tiny` `vim.nox` `vim.gtk3` `vimdiff` `view` `rvim` `rview` `ex` `nvim` `busybox` |
| [awk](https://gtfobins.github.io/gtfobins/awk/) | Linux | link, 1 | `awk` `mawk` `gawk` | `nawk` `original-awk` `busybox` `goawk` |
| [grep](https://www.gnu.org/software/grep/manual/) | Linux | Look up | `grep` `egrep` `fgrep` | `zgrep` `rg` |
| [C compilers](https://gtfobins.github.io/gtfobins/gcc/) | Linux | swap, 2 | `gcc` `cc` `clang` `g++` | `c89` `c99` `tcc` `clang++` `c++` |
| [Debian packages](https://manpages.debian.org/apt) | Linux | same, 1 | `apt` `apt-get` | `aptitude` `dpkg` |
| [Red Hat packages](https://docs.redhat.com/) | Linux | swap, 1 | `yum` `dnf` | `microdnf` `dnf5` `rpm` `zypper` |
| [Python packages](https://pip.pypa.io/) | Linux | same, 1 | `pip` `pip3` | `pipx` `uv` `easy_install` |
| [Node packages](https://docs.npmjs.com/) | any system | swap, 2 | `npm` `npx` `yarn` `pnpm` | `bun` `bunx` `corepack` |
| [Create a user](https://manpages.debian.org/adduser). adduser calls useradd on Debian. On Red Hat it is a link to it | Linux | swap, 1 | `useradd` `adduser` | `newusers` |
| [Remove a user](https://manpages.debian.org/deluser) | Linux | swap, 1 | `userdel` `deluser` | none |
| [Create a group](https://manpages.debian.org/addgroup) | Linux | swap, 1 | `groupadd` `addgroup` | none |
| [Add a user to a group](https://manpages.debian.org/usermod) | Linux | Look up | `usermod` `gpasswd` `adduser` | `groupmod` `vigr` |
| [Load or remove a kernel module](https://man7.org/linux/man-pages/man8/kmod.8.html). All of them are links to kmod on current systems | Linux | link, 1 | `insmod` `modprobe` `rmmod` `kmod` | `lsmod` `depmod` `modinfo` |
| [Manage services](https://man7.org/linux/man-pages/man1/systemctl.1.html) | Linux | job, 2 | `systemctl` `service` | `initctl` `rc-service` `chkconfig` `update-rc.d` |
| [Run a container](https://docs.podman.io/). podman and nerdctl take docker's arguments | Linux | job, 2 | `docker` `podman` `nerdctl` | `ctr` `crictl` `runc` `crun` `buildah` |
| [Kubernetes client](https://docs.openshift.com/) | any system | job, 2 | `kubectl` `oc` | `k3s` `k9s` `helm` |
| [Run as another user](https://man7.org/linux/man-pages/man8/runuser.8.html) | Linux | job, 2 | `sudo` `su` `pkexec` | `doas` `run0` `runuser` `sudoedit` `setpriv` |
| [Schedule a job](https://man7.org/linux/man-pages/man1/crontab.1.html) | Linux | job, 2 | `crontab` `at` `systemd-run` | `atd` `batch` `anacron` `fcrontab` |
| [Keep running after logout](https://man7.org/linux/man-pages/man1/setsid.1.html) | Linux | job, 2 | `nohup` `setsid` | `disown` `screen` `tmux` `daemonize` |
| [Print a file](https://gtfobins.github.io/#+file-read). GTFOBins lists 199 programs that can read a file | Linux | job, 3 | `cat` `more` `less` `head` `tail` | `tac` `nl` `od` `xxd` `strings` `nano` `vi` `grep` `fgrep` `egrep` `echo` `base64` `dd` `sed` `awk` `cut` `sort` `view` |
| [Edit a file](https://gtfobins.github.io/#+file-write) | Linux | job, 2 | `vi` `vim` `nano` | `emacs` `ed` `nvim` `pico` `joe` `micro` `mcedit` `sed` `tee` |
| [Encode or decode](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `base64` `base32` `openssl` | `basenc` `base16` `base64plain` `base64url` `base64mime` `base64pem` `xxd` `uudecode` `uuencode` `python` `perl` |
| [Hex dumps](https://gtfobins.github.io/gtfobins/hexdump/) | Linux | job, 2 | `xxd` `hexdump` `od` | `hd` |
| [Delete a file](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `rm` `shred` `unlink` | `srm` `wipe` `find` `truncate` |
| [Copy or move a file](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `cp` `mv` | `rsync` `install` `dd` `ln` |
| [Copy to or from another host](https://gtfobins.github.io/#+upload) | any system | job, 2 | `scp` `sftp` `rsync` | `ftp` `lftp` `tftp` `smbclient` `rclone` `curl` `croc` `wormhole` |
| [Change the host firewall](https://wiki.nftables.org/) | Linux | job, 2 | `iptables` `nft` `ufw` `firewall-cmd` | `ip6tables` `iptables-legacy` `iptables-nft` `iptables-restore` `ebtables` `ipset` |
| [Read or clear logs](https://man7.org/linux/man-pages/man1/journalctl.1.html) | Linux | job, 2 | `journalctl` `dmesg` `last` | `lastb` `who` `w` `utmpdump` `lastlog` |
| [Network configuration](https://man7.org/linux/man-pages/man8/ss.8.html). ip and ss replace ifconfig, route and netstat, which newer systems do not install | Linux | job, 2 | `ifconfig` `ip` `route` `netstat` `ss` | `arp` `hostname` `nmcli` `networkctl` `resolvectl` |
| [Who am I](https://www.gnu.org/software/coreutils/manual/) | Linux | job, 2 | `whoami` `id` `groups` | `who` `w` `logname` `users` |
| [List processes](https://man7.org/linux/man-pages/man1/ps.1.html) | Linux | job, 2 | `ps` `top` `pgrep` | `htop` `pstree` `pidof` `lsof` `btop` |
| [Scan a network](https://nmap.org/) | any system | job, 2 | `nmap` `masscan` `zmap` | `nc` `ncat` `rustscan` `fping` `hping3` `naabu` `arp-scan` `nbtscan` `ipscan` |
| [Change file attributes or rights](https://man7.org/linux/man-pages/man1/chattr.1.html) | Linux | job, 2 | `chmod` `chown` `chattr` | `setfacl` `setcap` `chgrp` `install` |
| [Trace or read another process](https://gtfobins.github.io/gtfobins/gdb/) | Linux | job, 2 | `gdb` `strace` | `ltrace` `gcore` `lldb` `bpftrace` `rr` |
| [Web server processes](https://github.com/elastic/detection-rules). From the longest lists in Elastic's web shell rules | Linux | job, 3 | `nginx` `httpd` `apache2` `caddy` `lighttpd` `php-fpm` | `php-cgi` `php-fcgi` `lsphp` `litespeed` `uwsgi` `gunicorn` `uvicorn` `hypercorn` `daphne` `waitress-serve` `unicorn` `puma` `frankenphp` `node` `java` `tomcat` `catalina.sh` `varnishd` `haproxy` `traefik` `apache` `openresty` `lswsctrl` `httpd.worker` `starman` `mongrel` `mongrel_rails` `rails` `thin` `resin` `yaws` `webfsd` `hiawatha` `cherokee` `h2o` `tornado` `twistd` `sw-engine-fpm` `boa` `jetty` `flask` `php-cgi.cagefs` `roadrunner` `unitd` |
| [Web server processes](https://github.com/elastic/detection-rules) | Windows | job, 2 | `w3wp.exe` `httpd.exe` `nginx.exe` `php-cgi.exe` `tomcat.exe` | `php.exe` `php-win.exe` `caddy.exe` `java.exe` `javaw.exe` `node.exe` `tomcat8.exe` `tomcat9.exe` `tomcat10.exe` `iisexpress.exe` `ws_tomcatservice.exe` `umworkerprocess.exe` `lighttpd.exe` `frankenphp.exe` `phpdbg.exe` `roadrunner.exe` `unitd.exe` `openresty.exe` `traefik.exe` `arcsoc.exe` |
| [Script languages](https://gtfobins.github.io/#+reverse-shell) | any system | job, 2 | `python` `perl` `ruby` `php` | `python3` `lua` `node` `tclsh` `awk` `julia` `deno` `bun` `jrunscript` `jjs` `osascript` |
| [Programs that open a reverse shell](https://gtfobins.github.io/#+reverse-shell) | Linux | job, 2 | `nc` `ncat` `netcat` `socat` | `bash` `python` `perl` `php` `ruby` `busybox` `gawk` `go` `jjs` `jrunscript` `julia` `lua` `node` `openssl` `tclsh` `telnet` `zsh` `code` `socket` |
| [Download a file](https://gtfobins.github.io/#+download) | Linux | job, 2 | `curl` `wget` | `aria2c` `ftp` `tftp` `scp` `sftp` `smbclient` `lwp-download` `openssl` `nc` `socat` `whois` `finger` `python` `perl` `php` `ruby` `node` `lua` `julia` `jrunscript` `jjs` `busybox` `httpie` `axel` `yum` `apt-get` `dpkg` `git` |
| [Send a file out](https://gtfobins.github.io/#+upload) | Linux | job, 3 | `scp` `rsync` `sftp` `ftp` | `curl` `wget` `tftp` `smbclient` `nc` `socat` `openssl` `busybox` `python` `perl` `php` `ruby` `node` `whois` `finger` `restic` `rclone` `tailscale` `kubectl` `aws` `gsutil` `azcopy` |
| [Capture network traffic](https://attack.mitre.org/techniques/T1040/) | any system | job, 2 | `tcpdump` `tshark` `dumpcap` | `wireshark` `ngrep` `ettercap` `bettercap` `pktmon.exe` `netsh.exe` `windump.exe` |
| [SSH server processes](https://www.openssh.com/releasenotes.html). OpenSSH 9.8 moved each session into sshd-session | Linux | job, 2 | `sshd` `sshd-session` | `sshd-auth` `dropbear` |
| [Chat programs](https://github.com/SigmaHQ/sigma) | any system | job, 2 | `teams.exe` `slack.exe` `discord.exe` | `ms-teams.exe` `msteams.exe` `zoom.exe` `telegram.exe` `whatsapp.exe` `signal.exe` `webex.exe` `skype.exe` |
| [Windows processes that only the system starts](https://learn.microsoft.com/sysinternals/resources/windows-internals) | Windows | job, 3 | `smss.exe` `csrss.exe` `wininit.exe` `winlogon.exe` `services.exe` `lsass.exe` | `lsaiso.exe` `svchost.exe` `fontdrvhost.exe` `dwm.exe` `logonui.exe` `userinit.exe` `spoolsv.exe` `taskhostw.exe` `wermgr.exe` |
| [Terminals and shells](https://learn.microsoft.com/windows/terminal/) | Windows | job, 2 | `cmd.exe` `powershell.exe` `pwsh.exe` | `wt.exe` `windowsterminal.exe` `openconsole.exe` `conhost.exe` `powershell_ise.exe` `bash.exe` `wsl.exe` |
| [Stop a process](https://man7.org/linux/man-pages/man1/pgrep.1.html) | Linux | job, 2 | `kill` `pkill` `killall` | `killall5` `skill` `xkill` `fuser` `systemctl` `busybox` |
| [Search for files](https://man7.org/linux/man-pages/man1/find.1.html) | Linux | job, 2 | `find` `locate` | `mlocate` `plocate` `grep` `egrep` `fgrep` `rg` `fd` `ls` `tree` `whereis` `which` |
| [Encrypt with GnuPG](https://www.gnupg.org/documentation/manuals/gnupg/) | any system | link, 1 | `gpg` `gpg2` | `gpg.exe` `gpg2.exe` `gpgsm` |
| [sh](https://wiki.debian.org/Shell). sh is dash on Debian and Ubuntu, bash on Red Hat and busybox on Alpine | Linux | link, 1 | `sh` `dash` | `bash` `busybox` |
| [nc](https://wiki.debian.org/DebianAlternatives). nc points to nc.openbsd or nc.traditional on Debian and to ncat on Red Hat | Linux | link, 1 | `nc` `ncat` | `nc.openbsd` `nc.traditional` `busybox` |
| [Shut down](https://man7.org/linux/man-pages/man8/reboot.8.html). All of them are links to systemctl under systemd | Linux | Look up | `reboot` `shutdown` `poweroff` `halt` `systemctl` | `init` `telinit` |
| [iptables](https://wiki.debian.org/nftables). iptables points to xtables-nft-multi | Linux | Look up | `iptables` `xtables-nft-multi` | `xtables-legacy-multi` `iptables-nft` `iptables-legacy` |
| [Compilers](https://wiki.debian.org/DebianAlternatives). gcc points to a file with the architecture and version in its name | Linux | Look up | `gcc` `cc` | `x86_64-linux-gnu-gcc-*` `aarch64-linux-gnu-gcc-*` `clang-*` |
| [Alpine and small containers](https://busybox.net/downloads/BusyBox.html). One file does the work of hundreds of commands. The path in the log is /bin/busybox for all of them | Linux | Look up | `busybox` | `sh` `ash` `wget` `nc` `vi` `awk` `cat` `cp` `mv` `rm` `ls` `ps` `chmod` `chown` `crontab` `nohup` `base64` `xxd` `tar` `gzip` `unzip` `find` `grep` `sed` `telnet` `tftp` `ftpget` `httpd` |
| [Download a file](https://www.loobins.io/binaries/nscurl/). nscurl adds no quarantine flag | macOS | job, 2 | `curl` `nscurl` | `osascript` `python3` `ruby` `perl` `php` `swift` `wget` `scp` `sftp` |
| [Create or change a user](https://www.loobins.io/binaries/sysadminctl/) | macOS | job, 2 | `dscl` `sysadminctl` `dseditgroup` | `dscacheutil` `pwpolicy` `createhomedir` |
| [Read passwords](https://www.loobins.io/binaries/security/) | macOS | job, 2 | `security` `osascript` | `sqlite3` `dscl` `sysadminctl` |
| [Load an agent or a daemon](https://www.loobins.io/binaries/launchctl/) | macOS | job, 2 | `launchctl` `osascript` | `sfltool` `defaults` `plutil` `PlistBuddy` `crontab` |
| [Edit a plist](https://www.loobins.io/binaries/defaults/) | macOS | job, 2 | `defaults` `plutil` `PlistBuddy` | `sed` `cp` `python3` |
| [Take a screenshot](https://www.loobins.io/binaries/screencapture/) | macOS | job, 2 | `screencapture` `osascript` | `ffmpeg` `swift` |
| [Turn off Gatekeeper](https://www.loobins.io/binaries/xattr/) | macOS | job, 2 | `spctl` `xattr` | `csrutil` `tccutil` `profiles` |
| [Pack files](https://www.loobins.io/binaries/ditto/) | macOS | job, 2 | `zip` `ditto` `tar` | `hdiutil` `7z` `rar` `gzip` |
| [System information](https://www.loobins.io/binaries/system_profiler/) | macOS | job, 2 | `system_profiler` `sw_vers` `sysctl` | `ioreg` `uname` `hostinfo` `scutil` |
| [Download a file](https://lolbas-project.github.io/#/download). LOLBAS lists 59. mshta, msiexec and regsvr32 fetch and run in one step | Windows | job, 2 | `certutil.exe` `bitsadmin.exe` `curl.exe` | `wget.exe` `powershell.exe` `pwsh.exe` `certreq.exe` `certoc.exe` `desktopimgdownldr.exe` `esentutl.exe` `expand.exe` `extrac32.exe` `finger.exe` `ftp.exe` `tftp.exe` `hh.exe` `ieexec.exe` `imewdbld.exe` `installutil.exe` `ldifde.exe` `makecab.exe` `diantz.exe` `mpcmdrun.exe` `mshta.exe` `msiexec.exe` `msxsl.exe` `msedge.exe` `printbrm.exe` `presentationhost.exe` `replace.exe` `xwizard.exe` `winget.exe` `appinstaller.exe` `cmdl32.exe` `configsecuritypolicy.exe` `squirrel.exe` `update.exe` `wsl.exe` `excel.exe` `winword.exe` `powerpnt.exe` |
| [Run a DLL](https://lolbas-project.github.io/#/execute) | Windows | job, 2 | `rundll32.exe` `regsvr32.exe` | `control.exe` `odbcconf.exe` `mavinject.exe` `regasm.exe` `regsvcs.exe` `installutil.exe` `msiexec.exe` `certoc.exe` `xwizard.exe` `verclsid.exe` `register-cimprovider.exe` `rasautou.exe` |
| [Run a script file](https://lolbas-project.github.io/#/execute) | Windows | job, 2 | `wscript.exe` `cscript.exe` `mshta.exe` `powershell.exe` `cmd.exe` | `pwsh.exe` `regsvr32.exe` `msxsl.exe` `wmic.exe` `cmstp.exe` `scriptrunner.exe` `hh.exe` `bash.exe` `wsl.exe` `python.exe` `node.exe` |
| [.NET tools that run code](https://lolbas-project.github.io/#/awl%20bypass). regasm and regsvcs take the same assembly | Windows | swap, 1 | `regasm.exe` `regsvcs.exe` | `installutil.exe` `msbuild.exe` `csi.exe` `rcsi.exe` `dnx.exe` `aspnet_compiler.exe` `microsoft.workflow.compiler.exe` `addinprocess.exe` `addinprocess32.exe` |
| [Compile code](https://lolbas-project.github.io/#/compile) | Windows | job, 2 | `csc.exe` `vbc.exe` `jsc.exe` | `ilasm.exe` `msbuild.exe` `cvtres.exe` `fsi.exe` `dotnet.exe` |
| [Start a program through another one](https://lolbas-project.github.io/#/execute) | Windows | job, 2 | `forfiles.exe` `pcalua.exe` `conhost.exe` | `scriptrunner.exe` `wmic.exe` `explorer.exe` `cmd.exe` `bash.exe` `wsl.exe` `syncappvpublishingserver.exe` `appvlp.exe` `ssh.exe` `wt.exe` `runscripthelper.exe` `waitfor.exe` `openconsole.exe` |
| [Schedule a task](https://learn.microsoft.com/windows-server/administration/windows-commands/schtasks). at.exe is refused since Windows 8 and Server 2012. The COM interface starts neither | Windows | job, 2 | `schtasks.exe` `at.exe` | `powershell.exe` `pwsh.exe` `wmic.exe` `taskeng.exe` |
| [Create or change a service](https://learn.microsoft.com/windows-server/administration/windows-commands/sc-create) | Windows | job, 2 | `sc.exe` | `net.exe` `net1.exe` `powershell.exe` `pwsh.exe` `wmic.exe` `reg.exe` `psservice.exe` `nssm.exe` `instsrv.exe` |
| [Change the registry](https://lolbas-project.github.io/#/ads) | Windows | job, 2 | `reg.exe` `regedit.exe` | `regini.exe` `powershell.exe` `pwsh.exe` `wmic.exe` `regedt32.exe` |
| [Delete shadow copies](https://learn.microsoft.com/windows-server/administration/windows-commands/vssadmin-delete-shadows). WMI and COM can delete them with no process at all | Windows | job, 2 | `vssadmin.exe` `wmic.exe` | `wbadmin.exe` `diskshadow.exe` `powershell.exe` `pwsh.exe` `bcdedit.exe` `vshadow.exe` |
| [Dump a process's memory](https://lolbas-project.github.io/#/dump) | Windows | job, 2 | `procdump.exe` `rundll32.exe` | `procdump64.exe` `taskmgr.exe` `comsvcs.dll` `createdump.exe` `dump64.exe` `dumpminitool.exe` `rdrleakdiag.exe` `sqldumper.exe` `tttracer.exe` `adplus.exe` `werfault.exe` `processhacker.exe` `procexp.exe` `procexp64.exe` |
| [Copy the Active Directory database](https://lolbas-project.github.io/#/dump) | Windows | job, 2 | `ntdsutil.exe` `vssadmin.exe` | `dsdbutil.exe` `diskshadow.exe` `esentutl.exe` `wbadmin.exe` `vshadow.exe` `wmic.exe` |
| [Copy a file that is in use](https://lolbas-project.github.io/#/copy) | Windows | job, 2 | `esentutl.exe` | `diskshadow.exe` `vssadmin.exe` `extrac32.exe` `expand.exe` `print.exe` `robocopy.exe` `rawcopy.exe` `rawcopy64.exe` |
| [Copy files](https://lolbas-project.github.io/#/copy) | Windows | job, 2 | `robocopy.exe` `xcopy.exe` | `cmd.exe` `esentutl.exe` `expand.exe` `extrac32.exe` `replace.exe` `print.exe` `colorcpl.exe` `makecab.exe` `bitsadmin.exe` `tar.exe` |
| [Pack files](https://attack.mitre.org/techniques/T1560/001/) | Windows | job, 2 | `rar.exe` `7z.exe` `winrar.exe` | `7za.exe` `7zr.exe` `tar.exe` `makecab.exe` `diantz.exe` `zip.exe` `winzip32.exe` `winzip64.exe` `wzzip.exe` `powershell.exe` `compact.exe` `peazip.exe` |
| [Change file rights](https://learn.microsoft.com/windows-server/administration/windows-commands/icacls) | Windows | swap, 1 | `icacls.exe` `cacls.exe` | `xcacls.exe` `takeown.exe` `subinacl.exe` `setacl.exe` `powershell.exe` |
| [Run on another host](https://attack.mitre.org/techniques/T1569/002/) | Windows | job, 2 | `psexec.exe` `wmic.exe` `winrs.exe` | `psexec64.exe` `psexesvc.exe` `paexec.exe` `schtasks.exe` `sc.exe` `at.exe` `powershell.exe` `pwsh.exe` `mstsc.exe` `ssh.exe` `csexec.exe` `remcom.exe` |
| [Who and where am I](https://attack.mitre.org/techniques/T1033/) | Windows | job, 3 | `whoami.exe` `systeminfo.exe` `hostname.exe` `ipconfig.exe` | `net.exe` `net1.exe` `quser.exe` `qwinsta.exe` `query.exe` `tasklist.exe` `netstat.exe` `route.exe` `arp.exe` `wmic.exe` `klist.exe` `cmdkey.exe` |
| [Look around a domain](https://attack.mitre.org/techniques/T1482/) | Windows | job, 2 | `nltest.exe` `net.exe` `dsquery.exe` | `net1.exe` `adfind.exe` `csvde.exe` `ldifde.exe` `dsget.exe` `setspn.exe` `gpresult.exe` `klist.exe` `nslookup.exe` `powershell.exe` `sharphound.exe` `adexplorer.exe` `adexplorer64.exe` |
| [List sessions](https://learn.microsoft.com/windows-server/administration/windows-commands/query). query user and query session start quser and qwinsta | Windows | starts, 1 | `query.exe` `quser.exe` `qwinsta.exe` | `qprocess.exe` `qappsrv.exe` |
| [List processes](https://learn.microsoft.com/windows-server/administration/windows-commands/tasklist) | Windows | job, 2 | `tasklist.exe` | `qprocess.exe` `wmic.exe` `powershell.exe` `pwsh.exe` `pslist.exe` `pslist64.exe` |
| [Stop a process](https://learn.microsoft.com/windows-server/administration/windows-commands/taskkill) | Windows | job, 2 | `taskkill.exe` | `tskill.exe` `wmic.exe` `powershell.exe` `pwsh.exe` `pskill.exe` `pskill64.exe` `ntsd.exe` `net.exe` `sc.exe` |
| [Clear or stop event logs](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | Windows | job, 2 | `wevtutil.exe` | `powershell.exe` `pwsh.exe` `wmic.exe` `auditpol.exe` `logman.exe` `reg.exe` `sc.exe` `net.exe` `mmc.exe` |
| [Change the firewall](https://learn.microsoft.com/windows-server/administration/windows-commands/netsh-advfirewall) | Windows | job, 2 | `netsh.exe` | `powershell.exe` `pwsh.exe` `reg.exe` `sc.exe` `wmic.exe` |
| [Wipe free space or a disk](https://lolbas-project.github.io/#/tamper) | Windows | job, 2 | `cipher.exe` `sdelete.exe` | `sdelete64.exe` `fsutil.exe` `format.com` `diskpart.exe` |
| [Programs that raise themselves](https://lolbas-project.github.io/#/uac%20bypass) | Windows | job, 2 | `fodhelper.exe` `computerdefaults.exe` `eventvwr.exe` `sdclt.exe` `wsreset.exe` | `slui.exe` `cmstp.exe` `iscsicpl.exe` `odbcad32.exe` `eudcedit.exe` `mmc.exe` `changepk.exe` `silentcleanup.exe` `msconfig.exe` `perfmon.exe` `colorcpl.exe` |
| [Tunnels](https://attack.mitre.org/techniques/T1572/) | any system | job, 2 | `ngrok.exe` `plink.exe` `ssh.exe` | `cloudflared.exe` `chisel.exe` `ligolo.exe` `devtunnel.exe` `code-tunnel.exe` `tailscale.exe` `frpc.exe` `gost.exe` `rclone.exe` `netsh.exe` `zerotier-one.exe` `localtonet.exe` `pinggy.exe` |
| [Copy to cloud storage](https://attack.mitre.org/techniques/T1567/002/) | any system | job, 2 | `rclone.exe` | `azcopy.exe` `megacmd.exe` `megasync.exe` `megacmdserver.exe` `winscp.exe` `winscp.com` `s3browser-con.exe` `aws.exe` `gsutil` `restic.exe` `filezilla.exe` `pscp.exe` `psftp.exe` `s5cmd.exe` `cyberduck.exe` `duck.exe` |
| [Office programs that start others](https://github.com/SigmaHQ/sigma) | Windows | job, 2 | `winword.exe` `excel.exe` `powerpnt.exe` `outlook.exe` | `mspub.exe` `visio.exe` `msaccess.exe` `onenote.exe` `onenotem.exe` `onenoteim.exe` `winproj.exe` `graph.exe` `eqnedt32.exe` `wordpad.exe` `wordview.exe` `olk.exe` `fltldr.exe` |
| [PDF readers that start others](https://github.com/elastic/detection-rules) | Windows | job, 2 | `acrord32.exe` `acrobat.exe` | `foxitpdfreader.exe` `foxitreader.exe` `rdrcef.exe` `acrocef.exe` `sumatrapdf.exe` `pdfxedit.exe` `nitropdf.exe` |
| [Browsers](https://github.com/elastic/detection-rules) | any system | job, 2 | `chrome.exe` `msedge.exe` `firefox.exe` | `brave.exe` `opera.exe` `vivaldi.exe` `iexplore.exe` `whale.exe` `dragon.exe` `msedgewebview2.exe` `browser.exe` `safari` `chromium.exe` `arc.exe` `tor.exe` `waterfox.exe` `librewolf.exe` `microsoftedge.exe` `comet.exe` |
| [Archivers that start a file](https://github.com/elastic/detection-rules) | Windows | job, 2 | `winrar.exe` `7zfm.exe` | `7zg.exe` `winzip32.exe` `winzip64.exe` `peazip.exe` `bandizip.exe` `explorer.exe` |
| [Coding agents and local models](https://github.com/elastic/detection-rules) | any system | job, 2 | `claude` `codex` `gemini-cli` `copilot` `cursor` | `claude.exe` `codex.exe` `grok` `qwen` `textgen` `text-generation-webui` `oobabooga` `lm_studio` `genaiscript` `llama-cli` `llama-server` `vllm` `cursor.exe` `windsurf` `aider` `ollama` `lmstudio` `jan` `gpt4all` `koboldcpp` `opencode` `goose` `amp` |

**Sysinternals.** Each tool below has a 64-bit build with `64` before `.exe`. They are `same`, 1, on
Windows: `accesschk.exe` `adexplorer.exe` `adinsight.exe` `adrestore.exe` `autologon.exe` `autoruns.exe`
`autorunsc.exe` `bginfo.exe` `cacheset.exe` `clockres.exe` `contig.exe` `coreinfo.exe` `coreinfoex.exe`
`dbgview.exe` `dbgviewcli.exe` `desktops.exe` `disk2vhd.exe` `diskext.exe` `diskmon.exe` `diskview.exe`
`du.exe` `findlinks.exe` `handle.exe` `hex2dec.exe` `junction.exe` `listdlls.exe` `livekd.exe` `loadord.exe`
`loadordc.exe` `logonsessions.exe` `movefile.exe` `notmyfault.exe` `notmyfaultc.exe` `ntfsinfo.exe`
`pendmoves.exe` `pipelist.exe` `procdump.exe` `procexp.exe` `procmon.exe` `procmonc.exe` `psexec.exe`
`psfile.exe` `psgetsid.exe` `psinfo.exe` `pskill.exe` `pslist.exe` `psloggedon.exe` `psloglist.exe`
`pspasswd.exe` `psping.exe` `psservice.exe` `psshutdown.exe` `pssuspend.exe` `rammap.exe` `regdelnull.exe`
`ru.exe` `sdelete.exe` `shareenum.exe` `sigcheck.exe` `streams.exe` `strings.exe` `sync.exe` `sysmon.exe`
`tcpvcon.exe` `tcpview.exe` `testlimit.exe` `vmmap.exe` `volumeid.exe` `whois.exe` `winobj.exe`
`zoomit.exe`.

### B.2 What other projects list, to look up

| Source and function | Programs |
|---|---|
| [LOLBAS: Download](https://lolbas-project.github.io/) | `appinstaller.exe` `bcp.exe` `bitsadmin.exe` `certoc.exe` `certreq.exe` `certutil.exe` `cmd.exe` `cmdl32.exe` `configsecuritypolicy.exe` `desktopimgdownldr.exe` `devtunnel.exe` `diantz.exe` `ecmangen.exe` `esentutl.exe` `excel.exe` `expand.exe` `extrac32.exe` `findstr.exe` `finger.exe` `ftp.exe` `gfxdownloadwrapper.exe` `hh.exe` `ieexec.exe` `imewdbld.exe` `installutil.exe` `ldifde.exe` `makecab.exe` `mmc.exe` `mpcmdrun.exe` `msaccess.exe` `msedge.exe` `msedge_proxy.exe` `mshta.exe` `msohtmed.exe` `msoxmled.exe` `mspub.exe` `msxsl.exe` `ngen.exe` `onedrivestandaloneupdater.exe` `outlook.exe` `photoviewer.dll` `powerpnt.exe` `presentationhost.exe` `printbrm.exe` `protocolhandler.exe` `replace.exe` `scrobj.dll` `shimgvw.dll` `squirrel.exe` `update.exe` `visio.exe` `vslaunchbrowser.exe` `winget.exe` `winproj.exe` `winword.exe` `wsl.exe` `wslc.exe` `xsd.exe` `xwizard.exe` |
| [LOLBAS: Execute](https://lolbas-project.github.io/) | `acccheckconsole.exe` `addinutil.exe` `adplus.exe` `advpack.dll` `agentexecutor.exe` `appcert.exe` `applauncher.exe` `appvlp.exe` `at.exe` `atbroker.exe` `bash.exe` `bginfo.exe` `bitsadmin.exe` `cdb.exe` `certoc.exe` `change.exe` `cl_invocation.ps1` `cl_loadassembly.ps1` `cl_mutexverifiers.ps1` `cmstp.exe` `code-tunnel.exe` `code.exe` `conhost.exe` `control.exe` `coregen.exe` `csi.exe` `customshellhost.exe` `dbgsrv.exe` `defaultpack.exe` `desk.cpl` `devinit.exe` `devtoolslauncher.exe` `diantz.exe` `diskshadow.exe` `dnscmd.exe` `dnx.exe` `dotnet-counters.exe` `dotnet-trace.exe` `dotnet.exe` `dxcap.exe` `explorer.exe` `extexport.exe` `forfiles.exe` `fsutil.exe` `ftp.exe` `gpscript.exe` `hh.exe` `ie4uinit.exe` `ieadvpack.dll` `iediagcmd.exe` `ieexec.exe` `ieframe.dll` `infdefaultinstall.exe` `installutil.exe` `intellitrace.exe` `launch-vsdevshell.ps1` `logger.exe` `makecab.exe` `manage-bde.wsf` `mavinject.exe` `mftrace.exe` `microsoft.codecoverage.console.exe` `microsoft.nodejstools.pressanykey.exe` `microsoft.workflow.compiler.exe` `microsoft.xsldebugger.host.exe` `mmc.exe` `mofcomp.exe` `mpiexec.exe` `msbuild.exe` `msconfig.exe` `mscopilot.exe` `mscopilot_proxy.exe` `msdeploy.exe` `msdt.exe` `msedge.exe` `msedge_proxy.exe` `msedgewebview2.exe` `mshta.exe` `mshtml.dll` `msiexec.exe` `msxsl.exe` `netsh.exe` `ngentask.exe` `ntsd.exe` `odbcconf.exe` `offlinescannershell.exe` `openconsole.exe` `pcalua.exe` `pcwrun.exe` `pcwutl.dll` `pester.bat` `pixtool.exe` `pnputil.exe` `powershell.exe` `presentationhost.exe` `procdump.exe` `provlaunch.exe` `pubprn.vbs` `query.exe` `rasautou.exe` `rcsi.exe` `regasm.exe` `register-cimprovider.exe` `regsvcs.exe` `regsvr32.exe` `remote.exe` `reset.exe` `rundll32.exe` `runexehelper.exe` `runonce.exe` `runscripthelper.exe` `schtasks.exe` `scp.exe` `scriptrunner.exe` `setres.exe` `settingsynchost.exe` `setupapi.dll` `setupugc.exe` `sftp.exe` `shdocvw.dll` `shell32.dll` `sigverif.exe` `sqlps.exe` `sqltoolsps.exe` `squirrel.exe` `ssh-keygen.exe` `ssh.exe` `stordiag.exe` `syncappvpublishingserver.exe` `syncappvpublishingserver.vbs` `syssetup.dll` `te.exe` `teams.exe` `texttransform.exe` `texttransformcore.exe` `tracker.exe` `ttdinject.exe` `tttracer.exe` `unregmp2.exe` `update.exe` `url.dll` `utilityfunctions.ps1` `vcxprojreader.exe` `verclsid.exe` `vsdiagnostics.exe` `vshadow.exe` `vsiisexelauncher.exe` `vsjitdebugger.exe` `vslaunchbrowser.exe` `vsls-agent.exe` `wab.exe` `wbemtest.exe` `wfmformat.exe` `windbg.exe` `winfile.exe` `winget.exe` `winrm.vbs` `wlrmdr.exe` `wmic.exe` `workfolders.exe` `write.exe` `wsb.exe` `wsl.exe` `wslc.exe` `wt.exe` `wuauclt.exe` `xbootmgr.exe` `xbootmgrsleep.exe` `xwizard.exe` `zipfldr.dll` |
| [LOLBAS: AWL Bypass](https://lolbas-project.github.io/) | `acccheckconsole.exe` `advpack.dll` `applaunch.exe` `aspnet_compiler.exe` `bash.exe` `bginfo.exe` `cmstp.exe` `coregen.exe` `dfshim.dll` `dfsvc.exe` `dotnet.exe` `fsi.exe` `fsianycpu.exe` `ieadvpack.dll` `installutil.exe` `microsoft.workflow.compiler.exe` `msbuild.exe` `msdeploy.exe` `msdt.exe` `msxsl.exe` `rcsi.exe` `regasm.exe` `regsvcs.exe` `regsvr32.exe` `remote.exe` `setupapi.dll` `squirrel.exe` `syssetup.dll` `tracker.exe` `update.exe` `visualuiaverifynative.exe` `vstest.console.exe` `wfc.exe` `winget.exe` `winrm.vbs` |
| [LOLBAS: ADS](https://lolbas-project.github.io/) | `bitsadmin.exe` `certutil.exe` `cmd.exe` `control.exe` `cscript.exe` `diantz.exe` `esentutl.exe` `expand.exe` `extrac32.exe` `findstr.exe` `forfiles.exe` `makecab.exe` `mavinject.exe` `mpcmdrun.exe` `mshta.exe` `msxsl.exe` `print.exe` `printbrm.exe` `reg.exe` `regedit.exe` `regini.exe` `rundll32.exe` `sc.exe` `tar.exe` `wmic.exe` `wscript.exe` |
| [LOLBAS: Compile](https://lolbas-project.github.io/) | `csc.exe` `ilasm.exe` `jsc.exe` `vbc.exe` |
| [LOLBAS: Tamper](https://lolbas-project.github.io/) | `cipher.exe` `fltmc.exe` `fsutil.exe` `vssadmin.exe` |
| [LOLBAS: Copy](https://lolbas-project.github.io/) | `bitsadmin.exe` `colorcpl.exe` `dtutil.exe` `esentutl.exe` `expand.exe` `extrac32.exe` `mpcmdrun.exe` `msdeploy.exe` `print.exe` `replace.exe` `tar.exe` `wmic.exe` |
| [LOLBAS: Upload](https://lolbas-project.github.io/) | `certreq.exe` `cmd.exe` `configsecuritypolicy.exe` `datasvcutil.exe` `testwindowremoteagent.exe` |
| [LOLBAS: Dump](https://lolbas-project.github.io/) | `adplus.exe` `comsvcs.dll` `createdump.exe` `diskshadow.exe` `dsdbutil.exe` `dump64.exe` `dumpminitool.exe` `ntdsutil.exe` `rdrleakdiag.exe` `sqldumper.exe` `tttracer.exe` `wbadmin.exe` |
| [LOLBAS: Credentials](https://lolbas-project.github.io/) | `cmdkey.exe` `findstr.exe` `reg.exe` `rpcping.exe` |
| [LOLBAS: UAC Bypass](https://lolbas-project.github.io/) | `computerdefaults.exe` `eudcedit.exe` `eventvwr.exe` `iscsicpl.exe` `mmc.exe` `odbcad32.exe` `wsreset.exe` |
| [LOLBAS: Reconnaissance](https://lolbas-project.github.io/) | `nmcap.exe` `pktmon.exe` `psr.exe` |
| [GTFOBins: file-read](https://gtfobins.github.io/) | `7z` `alpine` `apache2` `apache2ctl` `ar` `aria2c` `arj` `arp` `as` `ascii-xfr` `ascii85` `aspell` `atobm` `aws` `base32` `base58` `base64` `basenc` `basez` `bash` `bbot` `bc` `bconsole` `bridge` `bzip2` `cat` `check_cups` `check_log` `check_memory` `check_raid` `check_statusfile` `clamscan` `cmake` `cmp` `column` `comm` `cp` `cpio` `csplit` `csvtool` `cupsfilter` `curl` `cut` `date` `dd` `dialog` `diff` `dig` `dmesg` `docker` `dos2unix` `dosbox` `dotnet` `ed` `efax` `egrep` `elvish` `emacs` `eqn` `espeak` `exiftool` `expand` `expect` `fastfetch` `fgrep` `file` `find` `fmt` `fold` `fping` `gawk` `gcc` `gcore` `genisoimage` `git` `go` `grep` `gzip` `head` `hexdump` `highlight` `iconv` `ip` `jjs` `join` `jq` `jrunscript` `jshell` `julia` `ksshell` `last` `latex` `latexmk` `less` `links` `logrotate` `look` `ltrace` `lua` `lwp-download` `lwp-request` `m4` `make` `man` `mawk` `more` `mosquitto` `msgattrib` `msgcat` `msgconv` `msgfilter` `msgmerge` `msguniq` `mtr` `mutt` `mypy` `nano` `nasm` `neofetch` `nft` `nl` `nm` `nmap` `node` `nroff` `ntpdate` `octave` `od` `openssl` `openvpn` `pandoc` `paste` `pax` `pdflatex` `perl` `pg` `php` `pic` `pr` `ptx` `puppet` `pygmentize` `pyright` `python` `qpdf` `rake` `readelf` `redcarpet` `rev` `ruby` `rustc` `rustdoc` `rustfmt` `sed` `shuf` `socat` `soelim` `sort` `split` `sqlite3` `ss` `ssh` `ssh-copy-id` `ssh-keyscan` `strings` `sysctl` `tac` `tail` `tar` `tbl` `terraform` `tic` `tmux` `troff` `tsc` `ul` `unexpand` `uniq` `urlget` `uuencode` `vi` `vim` `w3m` `wall` `wc` `wget` `whiptail` `xargs` `xmodmap` `xmore` `xpad` `xxd` `xz` `yelp` `zcat` `zgrep` `zip` `zsh` `zsoelim` |
| [GTFOBins: file-write](https://gtfobins.github.io/) | `arj` `ash` `bash` `check_log` `cp` `cpio` `csh` `csplit` `csvtool` `curl` `dash` `dd` `dmidecode` `docker` `dos2unix` `dosbox` `ed` `elvish` `emacs` `exiftool` `find` `gawk` `gcc` `gdb` `git` `go` `gtester` `hashcat` `iconv` `iptables-save` `jjs` `jrunscript` `jshell` `julia` `latex` `less` `logrotate` `ltrace` `lua` `lwp-download` `make` `mawk` `mv` `mypy` `nano` `nmap` `node` `octave` `openssl` `pandoc` `pdflatex` `php` `puppet` `pwsh` `python` `redis` `rlwrap` `ruby` `rustc` `rustdoc` `screen` `script` `sed` `shred` `shuf` `socat` `sort` `split` `sqlite3` `ssh-copy-id` `strace` `tar` `tcpdump` `tcsh` `tee` `tsc` `update-alternatives` `varnishncsa` `vi` `virsh` `wget` `wireshark` `xxd` `zsh` |
| [GTFOBins: download](https://gtfobins.github.io/) | `ab` `aria2c` `bash` `code` `curl` `finger` `ftp` `jjs` `jrunscript` `julia` `lua` `lwp-download` `nc` `nginx` `node` `openssl` `perl` `php` `python` `ruby` `scp` `sftp` `smbclient` `socat` `ssh` `sshfs` `tar` `tftp` `wget` `whois` `yum` `zsh` |
| [GTFOBins: reverse-shell](https://gtfobins.github.io/) | `bash` `busybox` `code` `gawk` `go` `jjs` `jrunscript` `julia` `lua` `nc` `node` `openssl` `perl` `php` `python` `ruby` `socat` `socket` `tclsh` `telnet` `zsh` |
| [GTFOBins: shell](https://gtfobins.github.io/) | `aa-exec` `agetty` `ansible-playbook` `ansible-test` `aoss` `apt-get` `arch-nspawn` `ash` `asterisk` `at` `autoconf` `autoheader` `autoreconf` `bash` `bconsole` `borg` `bpftrace` `bundle` `busctl` `cabal` `capsh` `cdist` `certbot` `check_by_ssh` `check_ssl_cert` `choom` `chroot` `chrt` `clisp` `cmake` `cobc` `codex` `composer` `cpio` `cpulimit` `csh` `csvtool` `ctr` `dash` `dc` `debugfs` `dhclient` `distcc` `dmsetup` `doas` `docker` `dotnet` `dpkg` `dvips` `easyrsa` `ed` `elvish` `emacs` `enscript` `env` `ex` `expect` `fastfetch` `find` `firejail` `fish` `flock` `forge` `ftp` `fzf` `gawk` `gcc` `gdb` `gem` `genie` `ghc` `ghci` `ginsh` `git` `gnuplot` `go` `grc` `gtester` `guile` `hg` `hping3` `iftop` `ionice` `ip` `ispell` `java` `jjs` `joe` `jrunscript` `jshell` `jtag` `julia` `ksu` `kubectl` `latex` `latexmk` `ld.so` `less` `lftp` `loginctl` `logrotate` `logsave` `ltrace` `lua` `lxd` `m4` `mail` `make` `man` `mawk` `minicom` `more` `mosh-server` `msgfilter` `multitime` `mysql` `nano` `ncdu` `ncftp` `neofetch` `nice` `nmap` `node` `nohup` `npm` `nroff` `nsenter` `octave` `openvpn` `opkg` `pdflatex` `pdftex` `perf` `perl` `perlbug` `pexec` `pg` `php` `pic` `pidstat` `pip` `pkexec` `plymouth` `podman` `posh` `psftp` `psql` `puppet` `pwsh` `python` `r` `ranger` `rc` `restic` `rlwrap` `rpm` `rpmdb` `rpmquery` `rpmverify` `rsync` `rtorrent` `ruby` `run-parts` `runscript` `rustup` `sash` `scanmem` `scp` `screen` `script` `scrot` `sed` `service` `setarch` `setlock` `sftp` `sg` `slsh` `smbclient` `socat` `softlimit` `split` `sqlite3` `ssh` `ssh-agent` `sshfs` `sshpass` `sshuttle` `start-stop-daemon` `stdbuf` `strace` `su` `sudo` `systemctl` `systemd-run` `tar` `task` `taskset` `tasksh` `tclsh` `tcsh` `tdbtool` `telnet` `tex` `time` `timeout` `tmate` `tmux` `top` `torify` `torsocks` `unshare` `uv` `valgrind` `vi` `watch` `wg-quick` `wget` `xargs` `xdg-user-dir` `xdotool` `yarn` `yash` `yt-dlp` `zathura` `zip` `zsh` `zypper` |
| [GTFOBins: command](https://gtfobins.github.io/) | `acr` `aria2c` `at` `crash` `crontab` `dnf` `dnsmasq` `fail2ban-client` `fastfetch` `fzf` `less` `m4` `nohup` `opencode` `openvt` `php` `pkg` `procmail` `restic` `rpm` `rsyslogd` `rustup` `snap` `sshfs` `sysctl` `systemd-run` `tcpdump` `virsh` `yum` `zic` |
| [GTFOBins: bind-shell](https://gtfobins.github.io/) | `gawk` `go` `lua` `nc` `node` `socat` `socket` |
| [GTFOBins: upload](https://gtfobins.github.io/) | `ab` `bash` `busybox` `cancel` `code` `curl` `finger` `ftp` `hping3` `kubectl` `lp` `lua` `nc` `nginx` `node` `openssl` `perl` `php` `python` `restic` `rlogin` `ruby` `scp` `sftp` `smbclient` `socat` `ssh` `sshfs` `tailscale` `tar` `tftp` `wget` `whois` `zsh` |
| [GTFOBins: library-load](https://gtfobins.github.io/) | `bash` `curl` `ffmpeg` `ldconfig` `mysql` `nginx` `openssl` `python` `ruby` `ssh-keygen` `tclsh` |
| [LOOBins: Discovery](https://www.loobins.io/) | `GetFileInfo` `PlistBuddy` `csrutil` `defaults` `diskutil` `dns-sd` `dscacheutil` `dscl` `dsconfigad` `dseditgroup` `dsexport` `fdesetup` `ioreg` `kextstat` `kmutil` `last` `ldapsearch` `lsregister` `mdfind` `mdls` `mdutil` `networksetup` `notifyutil` `nvram` `odutil` `osascript` `pluginkit` `pmset` `profiles` `pwpolicy` `say` `scutil` `sfltool` `shortcuts` `socketfilterfw` `softwareupdate` `sqlite3` `sw_vers` `sysctl` `system_profiler` `systemextensionsctl` |
| [LOOBins: Credential Access](https://www.loobins.io/) | `PlistBuddy` `diskutil` `fdesetup` `jsc` `ldapsearch` `log` `osascript` `pbpaste` `pmset` `pwpolicy` `security` `sqlite3` `textutil` |
| [LOOBins: Collection](https://www.loobins.io/) | `PlistBuddy` `diskutil` `ditto` `hdiutil` `ioreg` `jsc` `kickstart` `ldapsearch` `mdls` `notifyutil` `osascript` `pbcopy` `pbpaste` `say` `screencapture` `shortcuts` `sqlite3` `streamzip` `textutil` `tmutil` |
| [LOOBins: Execution](https://www.loobins.io/) | `Script_Editor` `caffeinate` `funzip` `hdiutil` `jsc` `launchctl` `mdls` `open` `osascript` `pbcopy` `shortcuts` `ssh-keygen` `swift` `tclsh` `xattr` |
| [LOOBins: Stealth](https://www.loobins.io/) | `PlistBuddy` `Script_Editor` `SetFile` `caffeinate` `chflags` `diskutil` `ditto` `dsenableroot` `jsc` `kickstart` `killall` `kmutil` `mdfind` `mdls` `mdutil` `mktemp` `notifyutil` `nscurl` `osascript` `pbcopy` `plutil` `pwpolicy` `say` `shortcuts` `ssh-keygen` `swift` `textutil` `tftp` `tmutil` `trash` |
| [LOOBins: Command and Control](https://www.loobins.io/) | `PlistBuddy` `kickstart` `networksetup` `notifyutil` `nscurl` `osacompile` `pmset` `safaridriver` `snmptrap` `socketfilterfw` |
| [LOOBins: Privilege Escalation](https://www.loobins.io/) | `diskutil` `dseditgroup` `dsenableroot` `kmutil` `notifyutil` `osascript` `tmutil` |
| [LOOBins: Exfiltration](https://www.loobins.io/) | `ditto` `safaridriver` `shortcuts` `snmptrap` `streamzip` `sysadminctl` |
| [LOOBins: Impact](https://www.loobins.io/) | `diskutil` `fdesetup` `killall` `kmutil` `lsregister` `pkill` `profiles` `pwpolicy` `sysadminctl` `systemextensionsctl` `tmutil` |
| [LOOBins: Defense Impairment](https://www.loobins.io/) | `codesign` `csrutil` `defaults` `diskutil` `dseditgroup` `fdesetup` `kickstart` `killall` `kmutil` `log` `pkill` `pluginkit` `pmset` `pwpolicy` `security` `sfltool` `socketfilterfw` `spctl` `systemextensionsctl` `tccutil` `xattr` |
| [LOOBins: Persistence](https://www.loobins.io/) | `PlistBuddy` `SetFile` `defaults` `disown` `ditto` `dscl` `dseditgroup` `dsenableroot` `fdesetup` `kickstart` `kmutil` `launchctl` `pluginkit` `pmset` `pwpolicy` `socketfilterfw` `sysadminctl` `systemextensionsctl` `tftp` |
| [LOOBins: Reconnaissance](https://www.loobins.io/) | `csrutil` `dsexport` `mdfind` `say` |
| [LOOBins: Lateral Movement](https://www.loobins.io/) | `ditto` `dseditgroup` `kickstart` `osascript` `sharing` `snmptrap` `systemsetup` `tftp` |
| [LOOBins: Resource Development](https://www.loobins.io/) | `osacompile` `shortcuts` |
| [LOOBins: Initial Access](https://www.loobins.io/) | `shortcuts` `sysadminctl` |

### B.3 Operations

| Set | Log | When | Core | Also known |
|---|---|---|---|---|
| [Attach a managed policy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html). An inline policy or a new version of an attached policy gives the same rights | AWS CloudTrail | job, 2 | `AttachUserPolicy` `AttachRolePolicy` `AttachGroupPolicy` | `PutUserPolicy` `PutRolePolicy` `PutGroupPolicy` `CreatePolicyVersion` `SetDefaultPolicyVersion` `AddUserToGroup` |
| [Write an inline policy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `PutUserPolicy` `PutRolePolicy` `PutGroupPolicy` | `AttachUserPolicy` `AttachRolePolicy` `AttachGroupPolicy` `CreatePolicyVersion` |
| [Take a policy away](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `DetachUserPolicy` `DetachRolePolicy` `DetachGroupPolicy` | `DeleteUserPolicy` `DeleteRolePolicy` `DeleteGroupPolicy` `DeletePolicy` |
| [Change a managed policy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `CreatePolicyVersion` `SetDefaultPolicyVersion` | `CreatePolicy` |
| [Remove a permissions boundary](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `DeleteUserPermissionsBoundary` `DeleteRolePermissionsBoundary` | `PutUserPermissionsBoundary` `PutRolePermissionsBoundary` |
| [Give a user a new way to sign in](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `CreateAccessKey` `CreateLoginProfile` | `UpdateLoginProfile` `CreateServiceSpecificCredential` `UploadSSHPublicKey` `UploadSigningCertificate` `ResetServiceSpecificCredential` `UpdateAccessKey` |
| [Remove MFA](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `DeactivateMFADevice` `DeleteVirtualMFADevice` | none |
| [Trust another identity provider](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html) | AWS CloudTrail | job, 2 | `CreateSAMLProvider` `CreateOpenIDConnectProvider` | `UpdateSAMLProvider` `AddClientIDToOpenIDConnectProvider` `UpdateOpenIDConnectProviderThumbprint` `CreateTrustAnchor` |
| [Get temporary credentials](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecuritytokenservice.html) | AWS CloudTrail | job, 2 | `AssumeRole` `AssumeRoleWithSAML` `AssumeRoleWithWebIdentity` | `GetSessionToken` `GetFederationToken` `AssumeRoot` `GetRoleCredentials` `CreateSession` |
| [Blind CloudTrail](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudtrail.html). PutEventSelectors can leave the trail running and record nothing | AWS CloudTrail | job, 2 | `StopLogging` `DeleteTrail` | `UpdateTrail` `PutEventSelectors` `PutInsightSelectors` `DeleteEventDataStore` `StopEventDataStoreIngestion` `PutBucketLifecycle` `DeleteBucketPolicy` |
| [Blind AWS Config](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsconfig.html) | AWS CloudTrail | job, 2 | `StopConfigurationRecorder` `DeleteConfigurationRecorder` `DeleteDeliveryChannel` | `DeleteConfigRule` `PutConfigurationRecorder` `DeleteConfigurationAggregator` `DeleteRetentionConfiguration` |
| [Blind GuardDuty](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonguardduty.html). A filter that archives findings hides them without switching anything off | AWS CloudTrail | job, 2 | `DeleteDetector` `UpdateDetector` | `StopMonitoringMembers` `DisassociateMembers` `DeleteMembers` `DisassociateFromAdministratorAccount` `DisassociateFromMasterAccount` `CreateFilter` `CreateIPSet` `UpdateIPSet` `DeletePublishingDestination` `ArchiveFindings` |
| [Blind Security Hub](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecurityhub.html) | AWS CloudTrail | job, 2 | `DisableSecurityHub` `DisableSecurityHubV2` | `BatchUpdateFindings` `BatchUpdateFindingsV2` `BatchDisableStandards` `DisassociateMembers` `DeleteInsight` `UpdateFindings` |
| [Blind the network logs](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `DeleteFlowLogs` | `DeleteLogGroup` `DeleteLogStream` `PutRetentionPolicy` `DeleteResolverQueryLogConfig` |
| [Silence an alarm](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatch.html) | AWS CloudTrail | job, 2 | `DeleteAlarms` `DisableAlarmActions` | `PutMetricAlarm` `SetAlarmState` `DeleteRule` `DisableRule` `RemoveTargets` |
| [Delete stored logs](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html) | AWS CloudTrail | job, 2 | `DeleteLogGroup` `DeleteLogStream` | `PutRetentionPolicy` |
| [Remove a web firewall](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awswafv2.html) | AWS CloudTrail | job, 2 | `DeleteWebACL` `DisassociateWebACL` | `DeleteRule` `DeleteRuleGroup` `UpdateWebACL` `DeleteLoggingConfiguration` |
| [Open a security group](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html). ModifySecurityGroupRules changes a rule in place | AWS CloudTrail | job, 2 | `AuthorizeSecurityGroupIngress` | `ModifySecurityGroupRules` `AuthorizeSecurityGroupEgress` `ModifyInstanceAttribute` `ModifyNetworkInterfaceAttribute` `AuthorizeDBSecurityGroupIngress` |
| [Change a network ACL](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `CreateNetworkAclEntry` `ReplaceNetworkAclEntry` | `DeleteNetworkAclEntry` `CreateNetworkAcl` `ReplaceNetworkAclAssociation` |
| [Change a route](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `CreateRoute` `ReplaceRoute` | `DeleteRoute` `CreateRouteTable` `ReplaceRouteTableAssociation` `AssociateRouteTable` |
| [Share a disk or database copy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `ModifySnapshotAttribute` | `ModifyDBSnapshotAttribute` `ModifyDBClusterSnapshotAttribute` `ModifyImageAttribute` `CopySnapshot` `CreateStoreImageTask` `ExportImage` `CreateInstanceExportTask` `AuthorizeSnapshotAccess` |
| [Take an image out](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `ExportImage` `CreateInstanceExportTask` | `CreateStoreImageTask` `ModifyImageAttribute` `CopyImage` |
| [Read or change user data](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `ModifyInstanceAttribute` | `DescribeInstanceAttribute` `RunInstances` `CreateLaunchTemplate` `CreateLaunchTemplateVersion` |
| [Start machines](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `RunInstances` | `StartInstances` `RequestSpotInstances` `RequestSpotFleet` `CreateFleet` `CreateAutoScalingGroup` `UpdateAutoScalingGroup` |
| [Get a key onto a machine](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) | AWS CloudTrail | job, 2 | `CreateKeyPair` `ImportKeyPair` | `SendSSHPublicKey` `SendSerialConsoleSSHPublicKey` |
| [Open a shell on a machine](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html) | AWS CloudTrail | job, 2 | `SendCommand` `StartSession` | `ResumeSession` `CreateAssociation` `StartAutomationExecution` `SendSSHPublicKey` `ExecuteCommand` |
| [Read a secret](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecretsmanager.html) | AWS CloudTrail | job, 2 | `GetSecretValue` | `BatchGetSecretValue` `GetParameter` `GetParameters` `GetParametersByPath` `GetParameterHistory` `Decrypt` |
| [Read a parameter](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html) | AWS CloudTrail | job, 2 | `GetParameter` `GetParameters` | `GetParametersByPath` `GetParameterHistory` |
| [List a bucket](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | same, 1 | `ListObjects` `ListObjectsV2` | `ListObjectVersions` |
| [Copy an object](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | job, 2 | `GetObject` `CopyObject` | `SelectObjectContent` `UploadPartCopy` `CreateJob` `PutBucketReplication` |
| [Open a bucket](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | job, 2 | `PutBucketPolicy` `PutBucketAcl` | `DeleteBucketPolicy` `DeletePublicAccessBlock` `PutPublicAccessBlock` `PutObjectAcl` `PutAccessPointPolicy` `PutBucketWebsite` `PutBucketCors` |
| [Delete data](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) | AWS CloudTrail | job, 2 | `DeleteObject` `DeleteObjects` | `DeleteBucket` `PutBucketLifecycle` `PutBucketLifecycleConfiguration` `PutLifecycleConfiguration` `PutBucketVersioning` |
| [Make a key unusable](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awskeymanagementservice.html) | AWS CloudTrail | job, 2 | `DisableKey` `ScheduleKeyDeletion` | `DeleteImportedKeyMaterial` `PutKeyPolicy` `DeleteAlias` `RevokeGrant` `RetireGrant` |
| [Change a database](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html) | AWS CloudTrail | job, 2 | `ModifyDBInstance` `ModifyDBCluster` | `ResetDBParameterGroup` `ModifyDBParameterGroup` `ModifyDBClusterParameterGroup` |
| [Delete a database](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html) | AWS CloudTrail | job, 2 | `DeleteDBInstance` `DeleteDBCluster` | `DeleteGlobalCluster` `DeleteDBSnapshot` `DeleteDBClusterSnapshot` `DeleteDBInstanceAutomatedBackup` |
| [Restore a copy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonrds.html) | AWS CloudTrail | job, 2 | `RestoreDBInstanceFromDBSnapshot` | `RestoreDBInstanceToPointInTime` `RestoreDBInstanceFromS3` `RestoreDBClusterFromSnapshot` `RestoreDBClusterToPointInTime` `StartExportTask` |
| [Delete a backup](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsbackup.html) | AWS CloudTrail | job, 2 | `DeleteRecoveryPoint` `DeleteBackupVault` | `DeleteBackupPlan` `DeleteBackupVaultLockConfiguration` `DisassociateRecoveryPoint` `UpdateRecoveryPointLifecycle` `DeleteSnapshot` |
| [Change a function](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html). CloudTrail adds a date to these names, for example UpdateFunctionCode20150331v2. Match the start | AWS CloudTrail | job, 2 | `UpdateFunctionCode` `UpdateFunctionConfiguration` | `CreateFunction` `PublishLayerVersion` `PublishVersion` `UpdateAlias` `CreateEventSourceMapping` `AddPermission` |
| [Expose a function](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html) | AWS CloudTrail | job, 2 | `CreateFunctionUrlConfig` | `UpdateFunctionUrlConfig` `AddPermission` |
| [Run a function](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html) | AWS CloudTrail | same, 1 | `Invoke` `InvokeAsync` | `InvokeWithResponseStream` |
| [Call a model](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonbedrock.html) | AWS CloudTrail | same, 1 | `InvokeModel` `Converse` | `InvokeModelWithResponseStream` `ConverseStream` `InvokeModelWithBidirectionalStream` `StartAsyncInvoke` `CreateModelInvocationJob` |
| [Blind Bedrock](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonbedrock.html) | AWS CloudTrail | job, 2 | `DeleteModelInvocationLoggingConfiguration` | `PutModelInvocationLoggingConfiguration` `DeleteGuardrail` `UpdateGuardrail` |
| [Send mail](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonses.html) | AWS CloudTrail | same, 1 | `SendEmail` `SendRawEmail` | `SendBulkEmail` `SendTemplatedEmail` `SendBulkTemplatedEmail` `SendCustomVerificationEmail` |
| [Leave the organization's guard rails](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsorganizations.html) | AWS CloudTrail | job, 2 | `LeaveOrganization` `RemoveAccountFromOrganization` | `DetachPolicy` `DeletePolicy` `DisablePolicyType` `UpdatePolicy` `MoveAccount` |
| [Give access through Identity Center](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiamidentitycenter.html) | AWS CloudTrail | job, 2 | `CreateAccountAssignment` | `AttachManagedPolicyToPermissionSet` `PutInlinePolicyToPermissionSet` `ProvisionPermissionSet` `CreateGroupMembership` `AttachCustomerManagedPolicyReferenceToPermissionSet` |
| [Give access to a cluster](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelastickubernetesservice.html) | AWS CloudTrail | job, 2 | `CreateAccessEntry` `AssociateAccessPolicy` | `UpdateAccessEntry` `UpdateClusterConfig` `AssociateIdentityProviderConfig` |
| [Change an image](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerregistry.html) | AWS CloudTrail | job, 2 | `PutImage` | `BatchDeleteImage` `SetRepositoryPolicy` `PutRegistryPolicy` `PutReplicationConfiguration` `PutLifecyclePolicy` |
| [Give a directory role](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities). PIM writes its own names for the same change | Entra audit log | job, 2 | `Add member to role` `Add eligible member to role` | `Add member to role completed (PIM activation)` `Add member to role in PIM requested (permanent)` `Add member to role in PIM requested (timebound)` `Add eligible member to role in PIM requested (permanent)` `Add eligible member to role in PIM requested (timebound)` `Add eligible member to role in PIM completed (timebound)` `Add eligible member to role in PIM completed (permanent)` `Add member to role outside of PIM (permanent)` `Add scoped member to role` |
| [Give an application a credential](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | same, 1 | `Add service principal credentials` `Update application – Certificates and secrets management` | `Update application` `Update service principal` |
| [Give an application rights](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Consent to application` `Add delegated permission grant` `Add app role assignment to service principal` | `Add app role assignment grant to user` `Update application` `Add OAuth2PermissionGrant` |
| [Take ownership of an application](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Add owner to application` `Add owner to service principal` | `Add owner to group` |
| [Weaken conditional access](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Update conditional access policy` `Delete conditional access policy` | `Add conditional access policy` `Update named location` `Add named location` `Delete named location` `Update policy` |
| [Change a user's sign-in methods](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `User registered security info` `Admin registered security info` | `User deleted security info` `Admin deleted security info` `User changed default security info` `Admin updated security info` `User updated security info` `Update user` `Disable Strong Authentication` `Add Windows Hello for Business credential` `Add Passkey (device-bound) security key` |
| [Set a password](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Reset user password` `Reset password (by admin)` | `Change user password` `Change password (self-service)` `Reset password (self-service)` `Update user` |
| [Federate a domain](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Set domain authentication` `Set federation settings on domain` | `Add unverified domain` `Add verified domain` `Verify domain` `Update domain` |
| [Bring in a device](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Add device` `Register device` | `Add registered owner to device` `Add registered users to device` `Update device` |
| [Bring in a guest](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Entra audit log | job, 2 | `Invite external user` | `Add user` `Redeem external user invite` `Create user` `Invite external user with reset invitation status` |
| [Hide or forward mail with a rule](https://learn.microsoft.com/en-us/powershell/module/exchange/new-inboxrule). Outlook on the desktop logs UpdateInboxRules | Microsoft 365 audit log | job, 2 | `New-InboxRule` `Set-InboxRule` | `UpdateInboxRules` `Enable-InboxRule` `Set-Mailbox` `New-TransportRule` `Set-TransportRule` `Set-MailboxJunkEmailConfiguration` |
| [Reroute mail for everyone](https://learn.microsoft.com/en-us/powershell/module/exchange/new-transportrule) | Microsoft 365 audit log | job, 2 | `New-TransportRule` `Set-TransportRule` | `Enable-TransportRule` `Disable-TransportRule` `Remove-TransportRule` `New-JournalRule` `New-InboundConnector` `New-OutboundConnector` `Set-OutboundConnector` `Set-RemoteDomain` |
| [Open a mailbox to someone](https://learn.microsoft.com/en-us/powershell/module/exchange/add-mailboxpermission) | Microsoft 365 audit log | job, 2 | `Add-MailboxPermission` | `Add-RecipientPermission` `Add-MailboxFolderPermission` `Set-MailboxFolderPermission` `Set-Mailbox` `AddFolderPermissions` `ModifyFolderPermissions` `Add-RoleGroupMember` `New-ManagementRoleAssignment` |
| [Blind the audit log](https://learn.microsoft.com/en-us/powershell/module/exchange/set-adminauditlogconfig) | Microsoft 365 audit log | job, 2 | `Set-AdminAuditLogConfig` `Set-MailboxAuditBypassAssociation` | `Set-Mailbox` `Set-OrganizationConfig` `Remove-UnifiedAuditLogRetentionPolicy` |
| [Weaken mail protection](https://learn.microsoft.com/en-us/powershell/module/exchange/) | Microsoft 365 audit log | job, 2 | `Disable-AntiPhishRule` `Disable-SafeLinksRule` `Disable-SafeAttachmentRule` `Disable-MalwareFilterRule` | `Remove-AntiPhishRule` `Remove-AntiPhishPolicy` `Remove-SafeLinksRule` `Remove-SafeLinksPolicy` `Remove-SafeAttachmentRule` `Remove-SafeAttachmentPolicy` `Remove-MalwareFilterRule` `Remove-MalwareFilterPolicy` `Set-HostedContentFilterPolicy` `Set-HostedConnectionFilterPolicy` `Set-DkimSigningConfig` `New-TenantAllowBlockListItems` |
| [Delete mail](https://learn.microsoft.com/en-us/purview/audit-mailboxes) | Microsoft 365 audit log | job, 2 | `HardDelete` `SoftDelete` | `MoveToDeletedItems` `Remove-MailboxExportRequest` `New-ComplianceSearchAction` |
| [Send mail as someone else](https://learn.microsoft.com/en-us/purview/audit-mailboxes) | Microsoft 365 audit log | job, 2 | `SendAs` `SendOnBehalf` | `Send` |
| [Take files](https://learn.microsoft.com/en-us/purview/audit-log-activities). A sync client logs FileSyncDownloadedFull | Microsoft 365 audit log | job, 2 | `FileDownloaded` | `FileSyncDownloadedFull` `FileSyncDownloadedPartial` `FileAccessed` `FileCopied` `FilePreviewed` `FileAccessedExtended` |
| [Share files outside](https://learn.microsoft.com/en-us/purview/audit-log-activities) | Microsoft 365 audit log | job, 2 | `AnonymousLinkCreated` `SharingInvitationCreated` | `SecureLinkCreated` `AddedToSecureLink` `CompanyLinkCreated` `SharingSet` `AnonymousLinkUpdated` `AddedToGroup` |
| [Run a command on a machine](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Compute/virtualMachines/runCommand/action` | `Microsoft.Compute/virtualMachines/runCommands/write` `Microsoft.Compute/virtualMachines/extensions/write` `Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action` `Microsoft.Compute/virtualMachineScaleSets/extensions/write` `Microsoft.HybridCompute/machines/extensions/write` `Microsoft.HybridCompute/machines/runCommands/write` `Microsoft.SerialConsole/serialPorts/connect/action` `Microsoft.Automation/automationAccounts/jobs/write` |
| [Give a role](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Authorization/roleAssignments/write` | `Microsoft.Authorization/elevateAccess/Action` `Microsoft.Authorization/roleDefinitions/write` `Microsoft.Authorization/roleEligibilityScheduleRequests/write` `Microsoft.Authorization/roleAssignmentScheduleRequests/write` |
| [Read storage keys](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Storage/storageAccounts/listKeys/action` | `Microsoft.Storage/storageAccounts/regenerateKey/action` `Microsoft.Storage/storageAccounts/listAccountSas/action` `Microsoft.Storage/storageAccounts/listServiceSas/action` |
| [Blind Azure](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Insights/diagnosticSettings/delete` | `Microsoft.Insights/diagnosticSettings/write` `Microsoft.Network/networkWatchers/flowLogs/delete` `Microsoft.Network/networkWatchers/delete` `Microsoft.OperationalInsights/workspaces/delete` `Microsoft.EventHub/namespaces/eventhubs/delete` `Microsoft.EventHub/namespaces/delete` |
| [Take a disk](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations) | Azure activity log | job, 2 | `Microsoft.Compute/disks/beginGetAccess/action` | `Microsoft.Compute/snapshots/beginGetAccess/action` `Microsoft.Compute/snapshots/write` `Microsoft.Compute/restorePointCollections/restorePoints/retrieveSasUris/action` |
| [Read a vault](https://learn.microsoft.com/en-us/azure/key-vault/general/logging) | Key Vault log | job, 2 | `SecretGet` `KeyGet` `CertificateGet` | `SecretList` `KeyList` `CertificateList` `VaultGet` `SecretBackup` `KeyBackup` `SecretListVersions` `KeyDecrypt` `KeyUnwrap` |
| [Get a service account's credential](https://cloud.google.com/logging/docs/audit/services) | Google Cloud audit log | job, 2 | `google.iam.admin.v1.CreateServiceAccountKey` | `google.iam.admin.v1.UploadServiceAccountKey` `GenerateAccessToken` `GenerateIdToken` `SignBlob` `SignJwt` |
| [Give a role](https://cloud.google.com/logging/docs/audit/services) | Google Cloud audit log | job, 2 | `SetIamPolicy` | `google.iam.admin.v1.CreateRole` `google.iam.admin.v1.UpdateRole` `google.iam.admin.v1.SetIAMPolicy` |
| [Change the firewall](https://cloud.google.com/logging/docs/audit/services). The version at the front changes: v1, beta, alpha. Match the end | Google Cloud audit log | same, 1 | `v1.compute.firewalls.insert` `v1.compute.firewalls.patch` | `beta.compute.firewalls.insert` `v1.compute.firewalls.update` `v1.compute.firewallPolicies.addRule` `v1.compute.firewallPolicies.patchRule` `v1.compute.networkFirewallPolicies.addRule` `google.appengine.v1.Firewall.CreateIngressRule` |
| [Blind Google Cloud](https://cloud.google.com/logging/docs/audit/services) | Google Cloud audit log | job, 2 | `google.logging.v2.ConfigServiceV2.DeleteSink` `google.logging.v2.ConfigServiceV2.UpdateSink` | `google.logging.v2.ConfigServiceV2.DeleteBucket` `google.logging.v2.ConfigServiceV2.UpdateBucket` `google.logging.v2.ConfigServiceV2.CreateExclusion` `google.logging.v2.ConfigServiceV2.UpdateExclusion` `google.logging.v2.LoggingServiceV2.DeleteLog` |
| [Write an object](https://kubernetes.io/docs/reference/access-authn-authz/authorization/). kubectl apply sends a patch when the object exists | Kubernetes audit log | same, 1 | `create` `update` `patch` | `deletecollection` |
| [Read objects](https://kubernetes.io/docs/reference/access-authn-authz/authorization/). A list or a watch returns every secret in full | Kubernetes audit log | same, 1 | `get` `list` | `watch` |
| [Get into a pod](https://kubernetes.io/docs/reference/access-authn-authz/authorization/) | Kubernetes audit log | job, 2 | `pods/exec` `pods/attach` | `pods/portforward` `pods/ephemeralcontainers` `nodes/proxy` `pods/proxy` |
| [Start a pod](https://kubernetes.io/docs/reference/access-authn-authz/authorization/). Each of these creates pods | Kubernetes audit log | job, 2 | `pods` `deployments` | `daemonsets` `statefulsets` `replicasets` `jobs` `cronjobs` `replicationcontrollers` |
| [Give rights](https://kubernetes.io/docs/reference/access-authn-authz/authorization/) | Kubernetes audit log | job, 2 | `rolebindings` `clusterrolebindings` | `roles` `clusterroles` `serviceaccounts/token` |
| [Take code](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization) | GitHub audit log | job, 2 | `git.clone` | `git.fetch` `repo.download_zip` `repo.create` `private_repository_forking.enable` |
| [Change a sign-on policy](https://developer.okta.com/docs/reference/api/event-types/) | Okta system log | job, 2 | `application.policy.sign_on.update` `application.policy.sign_on.rule.delete` | `policy.rule.update` `policy.rule.delete` `policy.rule.deactivate` `policy.lifecycle.deactivate` `policy.lifecycle.delete` `application.policy.sign_on.deny_access` |
| [Give admin rights](https://developer.okta.com/docs/reference/api/event-types/) | Okta system log | job, 2 | `user.account.privilege.grant` | `group.privilege.grant` `iam.resourceset.bindings.add` `app.oauth2.client.privilege.grant` |
| [Remove a factor](https://developer.okta.com/docs/reference/api/event-types/) | Okta system log | job, 2 | `user.mfa.factor.deactivate` `user.mfa.factor.reset_all` | `user.mfa.factor.suspend` `system.mfa.factor.deactivate` `user.mfa.factor.update` |
| [Install a service](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697). 7045 is in System and 4697 in Security | Windows event log | Look up | `7045` `4697` | none |
| [Create or change a task](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698). 4702 is an update. 106 and 140 are in the TaskScheduler log | Windows event log | job, 2 | `4698` | `4702` `4700` `106` `140` |
| [Remove a task](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4699) | Windows event log | job, 2 | `4699` | `4701` `141` `142` |
| [Open an object](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) | Windows event log | job, 2 | `4656` `4663` | `4658` `4661` `4662` |
| [Add a member to a group](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management). Global, local and universal groups each have their own number. The second row is for distribution groups | Windows event log | same, 1 | `4728` `4732` `4756` | `4746` `4751` `4761` |
| [Create a group](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management) | Windows event log | same, 1 | `4727` `4731` `4754` | `4744` `4749` `4759` |
| [Set a password](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4724). 4723 is a user's own change and 4724 a reset | Windows event log | job, 2 | `4723` `4724` | `4738` |
| [Clear a log](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102). 1102 is for the Security log and 104 for the others | Windows event log | same, 1 | `1102` `104` | `517` |
| [Fail to sign in](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625). Kerberos and NTLM failures on a domain controller have numbers of their own | Windows event log | job, 2 | `4625` | `4771` `4776` `4768` |
| [Use someone else's credentials](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648) | Windows event log | job, 2 | `4648` | `4624` |
| [Add a firewall rule](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/). 2071 and 2097 are the same event on Windows 11 | Windows event log | same, 1 | `2004` | `2071` `2097` `4946` |
| [Reach a share](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145) | Windows event log | job, 2 | `5140` `5145` | none |
| [Change a directory object](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) | Windows event log | job, 2 | `5136` | `5137` `5138` `5139` `5141` |
| [Start a process](https://learn.microsoft.com/sysinternals/downloads/sysmon). 1 is Sysmon's | Windows event log | Look up | `4688` `1` | none |
| [Reach into another process](https://learn.microsoft.com/sysinternals/downloads/sysmon). Sysmon: remote thread, process access and process tampering | Windows event log | job, 2 | `8` `10` | `25` |
| [Change the registry](https://learn.microsoft.com/sysinternals/downloads/sysmon). Sysmon: key created, value set, renamed | Windows event log | job, 2 | `12` `13` | `14` `4657` |
| [Subscribe to WMI](https://learn.microsoft.com/sysinternals/downloads/sysmon) | Windows event log | job, 2 | `19` `20` `21` | `5861` |
| [Blocked by AppLocker](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/using-event-viewer-with-applocker) | Windows event log | same, 1 | `8004` `8007` | `8003` `8006` `8022` `8025` |
| [Defender found something](https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus) | Windows event log | job, 2 | `1116` | `1117` `1006` `1007` `1015` `1118` `1119` |
| [Defender switched off](https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus) | Windows event log | job, 2 | `5001` | `5004` `5007` `5010` `5012` `5013` |
| [Sign in by remote desktop](https://learn.microsoft.com/windows-server/remote/remote-desktop-services/) | Windows event log | job, 2 | `21` `25` | `1149` `22` `24` `4778` `4779` `4624` |
| [Ask for a ticket](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) | Windows event log | job, 2 | `4768` `4769` | `4770` |

### B.4 Places and file types

| Set | System | When | Core | Also known |
|---|---|---|---|---|
| [Script files](https://attack.mitre.org/techniques/T1059/) | Windows | job, 3 | `.vbs` `.js` `.hta` `.bat` `.cmd` `.ps1` `.wsf` | `.vbe` `.jse` `.wsh` `.sct` `.psm1` `.psd1` `.py` `.pyw` `.msh` `.msh1` `.msh2` `.cpl` `.reg` `.scf` `.url` |
| [Programs and libraries](https://learn.microsoft.com/windows/win32/debug/pe-format). All are PE files | Windows | Look up | `.exe` `.dll` `.scr` `.com` | `.pif` `.cpl` `.ocx` `.sys` `.drv` `.ax` `.efi` `.mui` `.tsp` `.acm` |
| [Archives](https://attack.mitre.org/techniques/T1560/) | any system | job, 2 | `.zip` `.rar` `.7z` | `.tar` `.gz` `.tgz` `.bz2` `.xz` `.cab` `.arj` `.lzh` `.ace` `.zst` `.z` `.iso` `.img` `.uue` `.wim` |
| [Disk images](https://attack.mitre.org/techniques/T1553/005/). Files inside do not always keep the mark of the web | any system | job, 2 | `.iso` `.img` | `.vhd` `.vhdx` `.dmg` `.wim` `.vmdk` |
| [Office files with macros](https://learn.microsoft.com/office/compatibility/office-file-format-reference) | Windows | job, 2 | `.docm` `.xlsm` `.pptm` | `.dotm` `.xltm` `.potm` `.xlsb` `.xlam` `.ppam` `.ppsm` `.sldm` `.doc` `.xls` `.ppt` `.xll` `.wll` `.rtf` `.accde` `.mde` `.slk` `.iqy` |
| [Web shells, by server](https://attack.mitre.org/techniques/T1505/003/) | any system | job, 3 | `.php` `.jsp` `.asp` `.aspx` | `.phtml` `.php3` `.php4` `.php5` `.php7` `.phar` `.inc` `.jspx` `.jspf` `.jsw` `.jsv` `.war` `.ashx` `.asmx` `.ascx` `.asax` `.cshtml` `.vbhtml` `.soap` `.cfm` `.cgi` `.pl` |
| [Files that open something else](https://attack.mitre.org/techniques/T1204/002/) | Windows | job, 2 | `.lnk` `.url` | `.scf` `.library-ms` `.searchconnector-ms` `.search-ms` `.website` `.pif` `.settingcontent-ms` `.rdp` |
| [Keys and certificates](https://attack.mitre.org/techniques/T1552/004/) | any system | job, 3 | `.pem` `.pfx` `.key` | `.p12` `.ppk` `.jks` `.keystore` `.kdbx` `.crt` `.cer` `.der` `.p7b` `.gpg` `.asc` `.ovpn` `.rdg` |
| [Memory dumps](https://attack.mitre.org/techniques/T1003/001/) | Windows | job, 2 | `.dmp` | `.mdmp` `.hdmp` `.dump` |
| [Databases](https://attack.mitre.org/techniques/T1486/) | any system | job, 2 | `.mdf` `.bak` `.sql` | `.ldf` `.ndf` `.dbf` `.mdb` `.accdb` `.sqlite` `.db` `.ora` `.myd` `.ibd` `.edb` `.dmp` |
| [Places anyone can write to](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html) | Linux | job, 2 | `/tmp/` `/var/tmp/` `/dev/shm/` | `/run/user/` `/run/shm/` `/var/run/` `/run/` `/var/lock/` `/run/lock/` `/var/crash/` `/dev/mqueue/` `/var/spool/cron/` `/home/` |
| [Places anyone can write to](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/). /tmp is a link to /private/tmp. Agents log the second | macOS | job, 2 | `/tmp/` `/private/tmp/` `/Users/Shared/` | `/var/tmp/` `/private/var/tmp/` `/var/folders/` `/private/var/folders/` `/Library/Caches/` `/Volumes/` |
| [Places a user can write to](https://github.com/api0cradle/UltimateAppLockerByPassList). The Windows folders in the second list are writable by any user by default | Windows | job, 3 | `\Temp\` `\Users\Public\` `\AppData\` `\ProgramData\` | `\Downloads\` `\Desktop\` `\Documents\` `\PerfLogs\` `\$Recycle.Bin\` `\Windows\Tasks\` `\Windows\Tracing\` `\Windows\System32\Tasks\` `\Windows\System32\spool\drivers\color\` `\Windows\System32\spool\PRINTERS\` `\Windows\System32\spool\SERVERS\` `\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\` `\Windows\Registration\CRMLog\` `\Windows\System32\Com\dmp\` `\Windows\SysWOW64\Tasks\` `\Windows\SysWOW64\Com\dmp\` `\Windows\debug\WIA\` `\Intel\` `\Users\Default\` `\Music\` `\Pictures\` `\Videos\` `\Contacts\` `\Favorites\` |
| [Places programs live](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html) | Linux | Look up | `/usr/bin/` `/bin/` `/usr/sbin/` `/sbin/` | `/usr/local/bin/` `/usr/local/sbin/` `/opt/` `/snap/bin/` `/usr/libexec/` `/home/linuxbrew/.linuxbrew/bin/` `/nix/store/` |
| [Places programs live](https://docs.brew.sh/Installation). Homebrew moved to /opt/homebrew on Apple silicon | macOS | Look up | `/usr/bin/` `/bin/` `/usr/local/bin/` | `/opt/homebrew/bin/` `/opt/homebrew/Cellar/` `/usr/sbin/` `/sbin/` `/opt/local/bin/` `/nix/store/` |
| [Windows program folders](https://learn.microsoft.com/windows/win32/winprog64/file-system-redirector). A 32-bit program sees Sysnative | Windows | Look up | `\Windows\System32\` `\Windows\SysWOW64\` | `\Windows\Sysnative\` `\Windows\WinSxS\` `\Windows\SysArm32\` `\Windows\SyChpe32\` |
| [Program Files](https://learn.microsoft.com/windows/win32/winprog64/wow64-implementation-details) | Windows | Look up | `\Program Files\` `\Program Files (x86)\` | `\Program Files (Arm)\` `\ProgramW6432\` `\PROGRA~1\` `\PROGRA~2\` |
| [Cron files](https://attack.mitre.org/techniques/T1053/003/) | Linux | job, 2 | `/etc/crontab` `/etc/cron.d/` `/var/spool/cron/` | `/etc/cron.hourly/` `/etc/cron.daily/` `/etc/cron.weekly/` `/etc/cron.monthly/` `/var/spool/cron/crontabs/` `/etc/anacrontab` `/var/spool/anacron/` `/var/spool/cron/atjobs/` `/var/spool/at/` `/etc/cron.allow` `/etc/cron.deny` |
| [systemd units](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) | Linux | job, 2 | `/etc/systemd/system/` `/usr/lib/systemd/system/` `/lib/systemd/system/` | `/usr/local/lib/systemd/system/` `/run/systemd/system/` `/run/systemd/generator/` `/etc/systemd/user/` `/usr/lib/systemd/user/` `/usr/local/lib/systemd/user/` `/home/*/.config/systemd/user/` `/home/*/.local/share/systemd/user/` `/root/.config/systemd/user/` `/root/.local/share/systemd/user/` `/etc/systemd/system-generators/` `/usr/lib/systemd/system-generators/` `/usr/local/lib/systemd/system-generators/` |
| [Shell start files](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) | Linux | job, 2 | `.bashrc` `.bash_profile` `.profile` | `.bash_login` `.bash_logout` `.bash_aliases` `.zshrc` `.zshenv` `.zprofile` `.zlogin` `.zlogout` `.kshrc` `.cshrc` `.tcshrc` `.login` `config.fish` `/etc/profile` `/etc/profile.d/` `/etc/bashrc` `/etc/bash.bashrc` `/etc/zsh/` `/etc/zshrc` `/etc/environment` |
| [Other files that start programs](https://attack.mitre.org/techniques/T1546/) | Linux | job, 2 | `/etc/rc.local` `/etc/init.d/` `/etc/rc.d/` | `/etc/ld.so.preload` `/etc/inittab` `/etc/xdg/autostart/` `/.config/autostart/` `/etc/udev/rules.d/` `/usr/lib/udev/rules.d/` `/etc/update-motd.d/` `/etc/modules` `/etc/modules-load.d/` `/etc/modprobe.d/` `/etc/NetworkManager/dispatcher.d/` `/etc/apt/apt.conf.d/` `/etc/dnf/plugins/` `/usr/lib/python3/dist-packages/` `/etc/dracut.conf.d/` `/etc/initramfs-tools/` `/etc/dbus-1/system.d/` `/etc/polkit-1/rules.d/` `/etc/pam.d/` `/etc/git/hooks/` |
| [Agents and daemons](https://support.apple.com/guide/terminal/script-management-with-launchd-apdc6c1077b-5d5d-4d35-9c19-60f2397b2369/mac) | macOS | job, 2 | `/Library/LaunchAgents/` `/Library/LaunchDaemons/` | `/System/Library/LaunchAgents/` `/System/Library/LaunchDaemons/` `/Users/*/Library/LaunchAgents/` `/Library/StartupItems/` `/Library/Security/SecurityAgentPlugins/` `/etc/periodic/` `/etc/emond.d/` `/Library/Preferences/com.apple.loginitems.plist` |
| [Startup folders](https://attack.mitre.org/techniques/T1547/001/) | Windows | job, 2 | `\Start Menu\Programs\Startup\` `\StartUp\` | `\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\` `\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\` |
| [Run keys](https://learn.microsoft.com/windows/win32/setupapi/run-and-runonce-registry-keys) | Windows | job, 2 | `\CurrentVersion\Run` `\CurrentVersion\RunOnce` | `\CurrentVersion\RunOnceEx` `\CurrentVersion\RunServices` `\CurrentVersion\RunServicesOnce` `\Policies\Explorer\Run` `\Wow6432Node\Microsoft\Windows\CurrentVersion\Run` `\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce` `\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run` `\Windows NT\CurrentVersion\Windows\Load` `\Windows NT\CurrentVersion\Windows\Run` |
| [Other keys read at logon](https://learn.microsoft.com/sysinternals/downloads/autoruns) | Windows | job, 2 | `\Winlogon\Shell` `\Winlogon\Userinit` | `\Winlogon\Notify` `\Winlogon\Taskman` `\Winlogon\GPExtensions` `\Winlogon\VmApplet` `\Environment\UserInitMprLogonScript` `\Active Setup\Installed Components` `\Windows\AppInit_DLLs` `\Session Manager\BootExecute` `\Session Manager\AppCertDlls` `\Control\Lsa\Security Packages` `\Control\Lsa\Authentication Packages` `\Control\Lsa\Notification Packages` `\Control Panel\Desktop\SCRNSAVE.EXE` `\Command Processor\AutoRun` `\Image File Execution Options` `\SilentProcessExit` `\Print\Monitors` `\Print\Environments` `\W32Time\TimeProviders` `\NetSh` `\Explorer\ShellServiceObjects` `\ShellServiceObjectDelayLoad` `\Explorer\SharedTaskScheduler` `\Explorer\Browser Helper Objects` `\AppCompatFlags\Custom` `\AppCompatFlags\InstalledSDB` |
| [The machine hive](https://learn.microsoft.com/windows/win32/sysinfo/registry-key-object-manager). One hive, spelled as the agent likes | Windows | Look up | `HKLM` `\REGISTRY\MACHINE` | `HKEY_LOCAL_MACHINE` `MACHINE` |
| [The user hive](https://learn.microsoft.com/windows/win32/sysinfo/registry-key-object-manager). HKCU is a view of HKEY_USERS\&lt;SID&gt;. Agents log the second | Windows | Look up | `HKCU` `HKEY_USERS` | `HKEY_CURRENT_USER` `HKU` `\REGISTRY\USER` `USER` |
| [Control sets](https://learn.microsoft.com/windows-hardware/drivers/install/hklm-system-currentcontrolset-control-registry-tree). Agents often log ControlSet001 | Windows | Look up | `\CurrentControlSet\` | `\ControlSet001\` `\ControlSet002\` |
| [Libraries that write a dump](https://learn.microsoft.com/windows/win32/api/minidumpapiset/nf-minidumpapiset-minidumpwritedump) | Windows | job, 2 | `dbghelp.dll` `dbgcore.dll` | `comsvcs.dll` `faultrep.dll` `dbgeng.dll` |
| [The PowerShell engine](https://learn.microsoft.com/powershell/scripting/developer/hosting/windows-powershell-host-quickstart) | Windows | job, 2 | `System.Management.Automation.dll` `System.Management.Automation.ni.dll` | none |
| [The task scheduler interface](https://learn.microsoft.com/windows/win32/taskschd/task-scheduler-start-page) | Windows | job, 2 | `taskschd.dll` | `mstask.dll` `taskcomp.dll` |
| [Browser passwords](https://attack.mitre.org/techniques/T1555/003/) | any system | job, 2 | `Login Data` `logins.json` | `key4.db` `key3.db` `cookies.sqlite` `Cookies` `Local State` `Web Data` `signons.sqlite` `Login Data For Account` |
| [Password files](https://attack.mitre.org/techniques/T1003/008/) | Linux | job, 2 | `/etc/shadow` `/etc/passwd` | `/etc/gshadow` `/etc/shadow-` `/etc/passwd-` `/etc/security/opasswd` `/etc/master.passwd` `/run/shadow` `/var/backups/shadow.bak` |
| [Who may become root](https://attack.mitre.org/techniques/T1548/003/) | Linux | job, 2 | `/etc/sudoers` | `/etc/sudoers.d/` `/etc/doas.conf` `/etc/polkit-1/` `/etc/pam.d/` `/etc/group` |
| [Cloud keys on disk](https://attack.mitre.org/techniques/T1552/001/) | any system | job, 2 | `/.aws/credentials` `/.kube/config` `/.azure/` | `/.aws/config` `/.config/gcloud/` `/.docker/config.json` `/.config/gh/hosts.yml` `/.git-credentials` `/.netrc` `/.npmrc` `/.pypirc` `/.terraform.d/credentials.tfrc.json` `/.oci/config` `/.config/doctl/config.yaml` `/.vault-token` `/.ssh/` |
| [SSH keys](https://man.openbsd.org/ssh-keygen) | any system | job, 2 | `id_rsa` `id_ed25519` | `id_ecdsa` `id_dsa` `id_ed25519_sk` `id_ecdsa_sk` `identity` `/etc/ssh/ssh_host_` |
| [Files that let an SSH key in](https://man.openbsd.org/sshd) | any system | job, 2 | `authorized_keys` `authorized_keys2` | `/etc/ssh/sshd_config` `/etc/ssh/sshd_config.d/` `.ssh/rc` `/etc/ssh/sshrc` |
| [Password stores](https://attack.mitre.org/techniques/T1003/) | Windows | job, 2 | `ntds.dit` `\config\SAM` `\config\SECURITY` | `\config\SYSTEM` `\RegBack\SAM` `\RegBack\SYSTEM` `\Microsoft\Credentials\` `\Microsoft\Protect\` `\Microsoft\Vault\` `\repair\SAM` `\Panther\unattend.xml` `\Sysprep\unattend.xml` `\Policies\*\Groups.xml` |
| [Logs worth wiping](https://attack.mitre.org/techniques/T1070/002/) | Linux | job, 2 | `/var/log/wtmp` `/var/log/auth.log` `/var/log/syslog` | `/var/log/btmp` `/var/log/lastlog` `/var/run/utmp` `/run/utmp` `/var/log/secure` `/var/log/messages` `/var/log/audit/` `/var/log/journal/` `/run/log/journal/` `/var/log/cron` `.bash_history` `.zsh_history` |
| [Cloud metadata address](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) | any system | job, 2 | `169.254.169.254` | `fd00:ec2::254` `169.254.170.2` `169.254.170.23` `fd00:ec2::23` `metadata.google.internal` `metadata.goog` `168.63.129.16` `100.100.100.200` `2852039166` `0xa9fea9fe` `0251.0376.0251.0376` |
| [Remote access ports](https://www.iana.org/assignments/service-names-port-numbers/) | any system | Look up | `22` `3389` `5985` | `5986` `23` `445` `135` `5900` `5800` `2222` `3388` `47001` |
| [Addresses that are not the internet](https://www.iana.org/assignments/iana-ipv4-special-registry/). A rule that means outside addresses should name the IPv6 ranges too | any system | Look up | `10.0.0.0/8` `172.16.0.0/12` `192.168.0.0/16` | `127.0.0.0/8` `169.254.0.0/16` `100.64.0.0/10` `192.0.0.0/24` `192.0.2.0/24` `198.18.0.0/15` `198.51.100.0/24` `203.0.113.0/24` `224.0.0.0/4` `240.0.0.0/4` `::1` `fe80::/10` `fc00::/7` `ff00::/8` `2001:db8::/32` |

### B.5 Spellings

PowerShell accepts five characters before an option: a hyphen, an en dash (U+2013), an em dash (U+2014), a
horizontal bar (U+2015) and a slash. It also accepts every shortened form below.

| Option | Forms |
|---|---|
| `-encodedcommand` | `e` `en` `enc` `enco` `encod` `encode` `encoded` `encodedc` `encodedco` `encodedcom` `encodedcomm` `encodedcomma` `encodedcomman` `encodedcommand` `ec` |
| `-encodedarguments` | `encodeda` `encodedar` `encodedarg` `encodedargu` `encodedargum` `encodedargume` `encodedargumen` `encodedargument` `encodedarguments` `ea` |
| `-command` | `c` `co` `com` `comm` `comma` `comman` `command` |
| `-commandwithargs` | `commandwithargs` `cwa` |
| `-executionpolicy` | `ex` `exe` `exec` `execu` `execut` `executi` `executio` `execution` `executionp` `executionpo` `executionpol` `executionpoli` `executionpolic` `executionpolicy` `ep` |
| `-file` | `f` `fi` `fil` `file` |
| `-windowstyle` | `w` `wi` `win` `wind` `windo` `window` `windows` `windowst` `windowsty` `windowstyl` `windowstyle` |
| `-noprofile` | `nop` `nopr` `nopro` `noprof` `noprofi` `noprofil` `noprofile` |
| `-noninteractive` | `noni` `nonin` `nonint` `noninte` `noninter` `nonintera` `noninterac` `noninteract` `noninteracti` `noninteractiv` `noninteractive` |
| `-noexit` | `noe` `noex` `noexi` `noexit` |
| `-nologo` | `nol` `nolo` `nolog` `nologo` |
| `-inputformat` | `inp` `inpu` `input` `inputf` `inputfo` `inputfor` `inputform` `inputforma` `inputformat` `if` |
| `-outputformat` | `o` `ou` `out` `outp` `outpu` `output` `outputf` `outputfo` `outputfor` `outputform` `outputforma` `outputformat` `of` |
| `-version` | `v` `ve` `ver` `vers` `versi` `versio` `version` |
| `-sta` | `sta` |
| `-mta` | `mta` |
| `-configurationname` | `config` `configu` `configur` `configura` `configurat` `configurati` `configuratio` `configuration` `configurationn` `configurationna` `configurationnam` `configurationname` |
| `-configurationfile` | `configurationfile` |
| `-custompipename` | `cus` `cust` `custo` `custom` `customp` `custompi` `custompip` `custompipe` `custompipen` `custompipena` `custompipenam` `custompipename` |
| `-workingdirectory` | `wo` `wor` `work` `worki` `workin` `working` `workingd` `workingdi` `workingdir` `workingdire` `workingdirec` `workingdirect` `workingdirecto` `workingdirector` `workingdirectory` `wd` |
| `-settingsfile` | `settings` `settingsf` `settingsfi` `settingsfil` `settingsfile` |
| `-interactive` | `i` `in` `int` `inte` `inter` `intera` `interac` `interact` `interacti` `interactiv` `interactive` |
| `-login` | `l` `lo` `log` `logi` `login` |
| `-help` | `h` `he` `hel` `help` |

| PowerShell command | Aliases |
|---|---|
| `Add-Content` | `ac` |
| `Clear-Content` | `clc` |
| `Clear-History` | `clhy` |
| `Clear-Host` | `clear` `cls` |
| `Clear-Item` | `cli` |
| `Clear-ItemProperty` | `clp` |
| `Clear-Variable` | `clv` |
| `Compare-Object` | `compare` `diff` |
| `Connect-PSSession` | `cnsn` |
| `Convert-Path` | `cvpa` |
| `Copy-Item` | `copy` `cp` `cpi` |
| `Copy-ItemProperty` | `cpp` |
| `Disable-PSBreakpoint` | `dbp` |
| `Disconnect-PSSession` | `dnsn` |
| `Enable-PSBreakpoint` | `ebp` |
| `Enter-PSSession` | `etsn` |
| `Exit-PSSession` | `exsn` |
| `Export-Alias` | `epal` |
| `Export-Csv` | `epcsv` |
| `Export-PSSession` | `epsn` |
| `ForEach-Object` | `%` `foreach` |
| `Format-Custom` | `fc` |
| `Format-List` | `fl` |
| `Format-Table` | `ft` |
| `Format-Wide` | `fw` |
| `Get-Alias` | `gal` |
| `Get-ChildItem` | `dir` `gci` `ls` |
| `Get-Command` | `gcm` |
| `Get-Content` | `cat` `gc` `type` |
| `Get-Error` | `gerr` |
| `Get-History` | `ghy` `h` `history` |
| `Get-Item` | `gi` |
| `Get-ItemProperty` | `gp` |
| `Get-ItemPropertyValue` | `gpv` |
| `Get-Job` | `gjb` |
| `Get-Location` | `gl` `pwd` |
| `Get-Member` | `gm` |
| `Get-Module` | `gmo` |
| `Get-PSBreakpoint` | `gbp` |
| `Get-PSCallStack` | `gcs` |
| `Get-PSDrive` | `gdr` |
| `Get-PSSession` | `gsn` |
| `Get-Process` | `gps` `ps` |
| `Get-Service` | `gsv` |
| `Get-Unique` | `gu` |
| `Get-Variable` | `gv` |
| `Get-WmiObject` | `gwmi` |
| `Group-Object` | `group` |
| `Import-Alias` | `ipal` |
| `Import-Csv` | `ipcsv` |
| `Import-Module` | `ipmo` |
| `Import-PSSession` | `ipsn` |
| `Invoke-Command` | `icm` |
| `Invoke-Expression` | `iex` |
| `Invoke-History` | `ihy` `r` |
| `Invoke-Item` | `ii` |
| `Invoke-RestMethod` | `irm` |
| `Invoke-WMIMethod` | `iwmi` |
| `Invoke-WebRequest` | `curl` `iwr` `wget` |
| `Measure-Object` | `measure` |
| `Move-Item` | `mi` `move` `mv` |
| `Move-ItemProperty` | `mp` |
| `New-Alias` | `nal` |
| `New-Item` | `ni` |
| `New-Module` | `nmo` |
| `New-PSDrive` | `mount` `ndr` |
| `New-PSSession` | `nsn` |
| `New-PSSessionConfigurationFile` | `npssc` |
| `New-Variable` | `nv` |
| `Out-GridView` | `ogv` |
| `Out-Host` | `oh` |
| `Pop-Location` | `popd` |
| `Push-Location` | `pushd` |
| `Receive-Job` | `rcjb` |
| `Receive-PSSession` | `rcsn` |
| `Remove-Item` | `del` `erase` `rd` `ri` `rm` `rmdir` |
| `Remove-ItemProperty` | `rp` |
| `Remove-Job` | `rjb` |
| `Remove-Module` | `rmo` |
| `Remove-PSBreakpoint` | `rbp` |
| `Remove-PSDrive` | `rdr` |
| `Remove-PSSession` | `rsn` |
| `Remove-Variable` | `rv` |
| `Remove-WMIObject` | `rwmi` |
| `Rename-Item` | `ren` `rni` |
| `Rename-ItemProperty` | `rnp` |
| `Resolve-Path` | `rvpa` |
| `Resume-Job` | `rujb` |
| `Select-Object` | `select` |
| `Select-String` | `sls` |
| `Set-Alias` | `sal` |
| `Set-Content` | `sc` |
| `Set-Item` | `si` |
| `Set-ItemProperty` | `sp` |
| `Set-Location` | `cd` `chdir` `sl` |
| `Set-PSBreakpoint` | `sbp` |
| `Set-Variable` | `set` `sv` |
| `Set-WMIInstance` | `swmi` |
| `Show-Command` | `shcm` |
| `Sort-Object` | `sort` |
| `Start-Job` | `sajb` |
| `Start-Process` | `saps` `start` |
| `Start-Service` | `sasv` |
| `Start-Sleep` | `sleep` |
| `Stop-Job` | `spjb` |
| `Stop-Process` | `kill` `spps` |
| `Stop-Service` | `spsv` |
| `Suspend-Job` | `sujb` |
| `Tee-Object` | `tee` |
| `Trace-Command` | `trcm` |
| `Wait-Job` | `wjb` |
| `Where-Object` | `?` `where` |
| `Write-Output` | `echo` `write` |
| `help` | `man` |
| `mkdir` | `md` |
| `powershell_ise.exe` | `ise` |

| Tool | To | Forms |
|---|---|---|
| [certutil](https://learn.microsoft.com/windows-server/administration/windows-commands/certutil) | fetch a file. Takes / and - alike | `-urlcache -f` `-verifyctl -f` `-URL` `/urlcache` |
| [certutil](https://learn.microsoft.com/windows-server/administration/windows-commands/certutil) | decode | `-decode` `-decodehex` `/decode` |
| [bitsadmin](https://learn.microsoft.com/windows-server/administration/windows-commands/bitsadmin) | fetch a file. A job can be built in steps, with no /transfer | `/transfer` `/addfile` `/create` `/SetNotifyCmdLine` |
| [schtasks](https://learn.microsoft.com/windows-server/administration/windows-commands/schtasks) | create a task | `/create` `/change` `/run` `-create` |
| [reg](https://learn.microsoft.com/windows-server/administration/windows-commands/reg) | write a value | `add` `import` `restore` `load` `copy` |
| [net](https://learn.microsoft.com/windows-server/administration/windows-commands/net-user) | work with users and groups. net accepts /add and /ad | `user` `localgroup` `group` `accounts` |
| [netsh](https://learn.microsoft.com/windows-server/administration/windows-commands/netsh-advfirewall) | change the firewall | `advfirewall firewall` `firewall` `advfirewall set` `interface portproxy` |
| [sc](https://learn.microsoft.com/windows-server/administration/windows-commands/sc-config) | change a service | `create` `config` `failure` `sdset` `start` `stop` |
| [vssadmin](https://learn.microsoft.com/windows-server/administration/windows-commands/vssadmin) | lose shadow copies. Shrinking the storage deletes them too | `delete shadows` `resize shadowstorage` |
| [wmic](https://learn.microsoft.com/windows/win32/wmisdk/wmic) | start or stop a process. wmic also takes /node and /format | `process call create` `process delete` `process terminate` |
| [rundll32](https://learn.microsoft.com/windows-server/administration/windows-commands/rundll32) | name a function. An export can be called by its number | `name` `#number` |
| [regsvr32](https://learn.microsoft.com/windows-server/administration/windows-commands/regsvr32) | run a script. Takes / and - alike | `/i:` `/n` `/u` `/s` `-i:` |
| [wevtutil](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | clear a log | `cl` `clear-log` |
| [wevtutil](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | switch a log off | `sl` `set-log` |
| [wevtutil](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil) | read a log | `qe` `query-events` `epl` `export-log` |
| [fsutil](https://learn.microsoft.com/windows-server/administration/windows-commands/fsutil-usn) | delete the journal | `usn deletejournal` |
| [curl](https://curl.se/docs/manpage.html) | save to a file. -o can stand inside a group: -sLo. Long options can be shortened | `-o` `--output` `-O` `--remote-name` `-J` `> file` |
| [curl](https://curl.se/docs/manpage.html) | send data | `-d` `--data` `--data-binary` `--data-raw` `--data-urlencode` `--json` `-F` `--form` `-T` `--upload-file` |
| [curl](https://curl.se/docs/manpage.html) | ignore certificates | `-k` `--insecure` `--proxy-insecure` |
| [curl](https://curl.se/docs/manpage.html) | use a proxy | `-x` `--proxy` `--socks5` `--socks5-hostname` `--socks4` `--socks4a` `--preproxy` |
| [wget](https://www.gnu.org/software/wget/manual/wget.html) | save to a file | `-O` `--output-document` `-P` `--directory-prefix` `-i` `--input-file` |
| [wget](https://www.gnu.org/software/wget/manual/wget.html) | send data | `--post-data` `--post-file` `--body-data` `--body-file` |
| [nc](https://nmap.org/ncat/guide/ncat-exec.html) | start a program. The OpenBSD version has neither. A named pipe does the same job | `-e` `-c` `--exec` `--sh-exec` `--lua-exec` |
| [base64](https://man7.org/linux/man-pages/man1/base64.1.html) | decode. -D is macOS | `-d` `--decode` `-D` `-di` |
| [tar](https://man7.org/linux/man-pages/man1/tar.1.html) | unpack. The dash is optional | `-x` `x` `--extract` `--get` |
| [tar](https://man7.org/linux/man-pages/man1/tar.1.html) | run a command | `--checkpoint-action` `--to-command` `-I` `--use-compress-program` |
| [chmod](https://man7.org/linux/man-pages/man1/chmod.1.html) | make executable | `+x` `a+x` `u+x` `755` `0755` `777` `700` `744` `711` |
| [chmod](https://man7.org/linux/man-pages/man1/chmod.1.html) | set the root bit | `u+s` `g+s` `4755` `4777` `2755` `6755` `+s` |
| [chattr](https://man7.org/linux/man-pages/man1/chattr.1.html) | lock a file | `+i` `-i` `=i` `+a` |
| [rm](https://man7.org/linux/man-pages/man1/rm.1.html) | delete everything below | `-rf` `-fr` `-r -f` `-Rf` `--recursive --force` |
| [crontab](https://man7.org/linux/man-pages/man1/crontab.1.html) | install jobs. A list read from input has no -e | `-e` `file` `-` `-r` |
| [useradd](https://man7.org/linux/man-pages/man8/useradd.8.html) | make a second root | `-u 0 -o` `--uid 0 --non-unique` `-ou 0` |
| [history](https://www.gnu.org/software/bash/manual/bash.html) | leave no history | `unset HISTFILE` `HISTFILE=/dev/null` `HISTSIZE=0` `HISTFILESIZE=0` `HISTCONTROL=ignorespace` `history -c` `set +o history` `export HISTFILE=` `ln -sf /dev/null` |
| [ssh](https://man.openbsd.org/ssh) | open a tunnel | `-L` `-R` `-D` `-w` `-J` `-o LocalForward` `-o RemoteForward` `-o DynamicForward` |
| [systemctl](https://man7.org/linux/man-pages/man1/systemctl.1.html) | switch a service off | `stop` `disable` `mask` `kill` `disable --now` |
| [iptables](https://man7.org/linux/man-pages/man8/iptables.8.html) | drop the rules | `-F` `--flush` `-X` `-P INPUT ACCEPT` |
| [docker](https://docs.docker.com/reference/cli/docker/container/run/) | reach the host | `--privileged` `--cap-add` `--pid=host` `--network=host` `--userns=host` `-v /` `--mount` `--device` `--security-opt` |
| [kubectl](https://kubernetes.io/docs/reference/kubectl/) | get into a pod | `exec` `attach` `debug` `cp` `port-forward` `run` |

### B.6 Who writes a field

An exclusion is `exclusion_attacker_controlled` when tests on the first two kinds are enough to satisfy it.
The third kind gives `exclusion_to_review`.

| Schema | Who | Fields |
|---|---|---|
| ECS | The attacker types it | `process.args` `process.command_line` `process.parent.args` `process.parent.command_line` `process.entry_leader.args` `process.env_vars` `process.title` `process.pe.original_file_name` `process.pe.product` `process.pe.company` `process.pe.description` `process.pe.file_version` `file.pe.original_file_name` `dll.pe.original_file_name` `process.Ext.memfd.name` `powershell.file.script_block_text` `registry.data.strings` `registry.value` `user_agent.original` `user_agent.name` `user_agent.version` `user_agent.os.name` `user_agent.device.name` `url.full` `url.original` `url.path` `url.query` `url.domain` `dns.question.name` `dns.question.registered_domain` `destination.domain` `source.domain` `http.request.method` `http.request.referrer` `http.request.body.content` `http.request.headers.authorization` `email.subject` `email.from.address` `email.sender.address` `message` `tls.client.server_name` `winlog.event_data.ServiceName` `winlog.event_data.TaskName` `winlog.event_data.WorkstationName` `aws.cloudtrail.request_parameters` `aws.cloudtrail.flattened.request_parameters.key` `azure.auditlogs.properties.userAgent` `azure.auditlogs.properties.initiated_by.app.displayName` `azure.signinlogs.properties.app_display_name` `azure.signinlogs.properties.device_detail.browser` `azure.signinlogs.properties.device_detail.operating_system` `okta.client.user_agent.raw_user_agent` `okta.actor.display_name` `o365.audit.ClientInfoString` `o365.audit.AffectedItems.Subject` `kubernetes.audit.requestURI` `kubernetes.audit.requestObject.spec.containers.image` `kubernetes.audit.objectRef.name` `kubernetes.audit.userAgent` `aws.eks.audit.requestURI` `aws.eks.audit.requestObject.spec.containers.image` `aws.eks.audit.objectRef.name` `gcp.audit.resource_name` `gcp.audit.labels.command.gke.io/command` `auditd.data.a0` `auditd.data.a1` `auditd.data.a2` `auditd.data.a3` |
| ECS | The attacker picks it by renaming, copying or choosing a folder | `process.executable` `process.name` `process.working_directory` `process.parent.executable` `process.parent.name` `process.Ext.effective_parent.executable` `process.Ext.effective_parent.name` `Effective_process.executable` `process.entry_leader.executable` `process.entry_leader.name` `process.session_leader.name` `process.session_leader.executable` `process.group_leader.name` `process.group_leader.executable` `file.path` `file.name` `file.extension` `file.directory` `file.target_path` `file.Ext.original.name` `file.Ext.original.path` `file.Ext.original.extension` `file.Ext.windows.zone_identifier` `dll.path` `dll.name` `driver.name` `driver.path` `registry.path` `registry.key` `network.application` `winlog.event_data.ImagePath` `winlog.event_data.ServiceFileName` `winlog.event_data.ProcessName` `winlog.event_data.CallerProcessName` `winlog.event_data.TargetImage` `winlog.event_data.CallTrace` |
| ECS | The attacker has it after taking over that account, host or address | `user.id` `user.name` `user.email` `user.domain` `user.effective.id` `user.target.domain` `user.Ext.real.id` `group.id` `group.name` `group.Ext.real.id` `process.user.id` `process.group.id` `process.parent.user.id` `process.parent.group.id` `process.real_user.id` `client.user.email` `client.user.id` `client.ip` `source.ip` `source.address` `source.port` `source.mac` `destination.ip` `destination.port` `destination.address` `host.name` `host.id` `host.ip` `aws.cloudtrail.user_identity.arn` `aws.cloudtrail.user_identity.access_key_id` `aws.cloudtrail.user_identity.session_context.session_issuer.arn` `aws.cloudtrail.resources.arn` `cloud.account.id` `azure.signinlogs.properties.app_id` `azure.signinlogs.properties.user_principal_name` `azure.signinlogs.properties.device_detail.device_id` `azure.signinlogs.properties.app_owner_tenant_id` `azure.graphactivitylogs.properties.service_principal_id` `azure.activitylogs.identity.claims.appid` `azure.platformlogs.identity.claim.appid` `azure.platformlogs.properties.log.user.username` `azure.tenant_id` `o365.audit.UserId` `o365.audit.ApplicationId` `o365.audit.AppId` `o365.audit.ClientAppId` `okta.actor.id` `okta.actor.alternate_id` `okta.authentication_context.external_session_id` `google_workspace.token.client.id` `kubernetes.audit.user.username` `kubernetes.audit.user.groups` `kubernetes.audit.impersonatedUser.username` `kubernetes.audit.sourceIPs` `kubernetes.audit.objectRef.namespace` `aws.eks.audit.user.username` `aws.eks.audit.user.groups` `aws.eks.audit.sourceIPs` `aws.eks.audit.objectRef.namespace` `winlog.event_data.SubjectUserName` `winlog.event_data.SubjectUserSid` `winlog.event_data.SubjectLogonId` `winlog.event_data.TargetUserName` `winlog.event_data.TargetUserSid` |
| ECS | The platform sets it | `event.action` `event.type` `event.category` `event.code` `event.kind` `event.outcome` `event.module` `event.dataset` `event.provider` `event.duration` `data_stream.dataset` `host.os.type` `process.pid` `process.parent.pid` `process.exit_code` `process.args_count` `process.parent.args_count` `process.interactive` `process.parent.interactive` `process.entry_leader.entry_meta.type` `process.hash.sha256` `process.code_signature.trusted` `process.code_signature.status` `process.code_signature.exists` `process.code_signature.subject_name` `process.code_signature.signing_id` `process.code_signature.team_id` `process.parent.code_signature.trusted` `process.parent.code_signature.subject_name` `process.parent.code_signature.team_id` `process.Ext.token.integrity_level_name` `dll.code_signature.trusted` `dll.code_signature.status` `dll.code_signature.subject_name` `dll.hash.sha256` `file.code_signature.status` `file.code_signature.trusted` `file.hash.sha256` `file.size` `source.as.number` `source.as.organization.name` `source.geo.country_iso_code` `source.geo.country_name` `destination.as.number` `destination.as.organization.name` `network.packets` `network.bytes` `network.protocol` `network.transport` `http.response.status_code` `aws.cloudtrail.user_identity.type` `aws.cloudtrail.user_identity.invoked_by` `aws.cloudtrail.event_category` `aws.cloudtrail.session_credential_from_console` `azure.signinlogs.category` `azure.signinlogs.properties.incoming_token_type` `azure.signinlogs.properties.authentication_protocol` `azure.signinlogs.properties.authentication_requirement` `azure.signinlogs.properties.authentication_processing_details` `azure.signinlogs.properties.is_interactive` `azure.signinlogs.properties.resource_id` `azure.signinlogs.properties.risk_state` `azure.signinlogs.properties.risk_level_aggregated` `azure.signinlogs.properties.status.error_code` `azure.signinlogs.properties.device_detail.is_managed` `azure.signinlogs.properties.device_detail.is_compliant` `azure.signinlogs.properties.device_detail.trust_type` `azure.identityprotection.properties.risk_state` `azure.identityprotection.properties.risk_level` `azure.auditlogs.operation_name` `o365.audit.UserType` `okta.outcome.reason` `okta.security_context.is_proxy` `github.actor_is_bot` `gcp.audit.request.metadata.ownerReferences.kind` `kubernetes.audit.verb` `kubernetes.audit.objectRef.resource` `kubernetes.audit.objectRef.subresource` `kubernetes.audit.annotations.authorization_k8s_io/decision` `aws.eks.audit.verb` `aws.eks.audit.objectRef.resource` `aws.eks.audit.objectRef.subresource` `winlog.event_data.IntegrityLevel` `winlog.event_data.Status` `winlog.event_data.GrantedAccess` `winlog.event_data.ObjectClass` `winlog.event_data.TicketOptions` `winlog.event_data.PrivilegeList` `winlog.event_data.CertIssuerName` |
| Sigma and Sysmon | The attacker types it | `CommandLine` `ParentCommandLine` `SourceCommandLine` `ScriptBlockText` `Payload` `ContextInfo` `Details` `NewValue` `OriginalFileName` `Product` `Company` `Description` `FileVersion` `ServiceName` `TaskName` `QueryName` `query` `DestinationHostname` `SourceHostname` `c-uri` `c-useragent` `cs-user-agent` `cs-referer` `cs-host` `cs-method` `cs-uri-query` `cs-cookie` `userAgent` `errorMessage` `Workstation` `WorkstationName` |
| Sigma and Sysmon | The attacker picks it by renaming, copying or choosing a folder | `Image` `ParentImage` `SourceImage` `TargetImage` `SourceParentImage` `ImageLoaded` `TargetFilename` `SourceFilename` `CurrentDirectory` `TargetObject` `PipeName` `ProcessName` `ParentProcessName` `NewProcessName` `CallingProcess` `Application` `ApplicationPath` `ModifyingApplication` `ImagePath` `ServiceFileName` `ObjectName` `RelativeTargetName` `ShareName` `FileNameBuffer` `ProcessNameBuffer` `CallTrace` `StartFunction` `StartModule` `exe` `RemoteName` `LocalName` |
| Sigma and Sysmon | The attacker has it after taking over that account, host or address | `User` `SourceUser` `TargetUser` `ParentUser` `SubjectUserName` `SubjectUserSid` `SubjectDomainName` `SubjectLogonId` `TargetUserName` `TargetUserSid` `TargetLogonId` `TargetServerName` `LogonId` `AccountName` `UserName` `ModifyingUser` `IpAddress` `IpPort` `SourceIp` `SourcePort` `DestinationIp` `DestinationPort` `ClientAddress` `RemoteAddress` `ServerAddress` `Computer` `sourceIPAddress` `userIdentity.arn` `actor.alternateId` |
| Sigma and Sysmon | The platform sets it | `EventID` `Channel` `Provider_Name` `EventType` `Initiated` `Protocol` `Signed` `Signature` `SignatureStatus` `Hashes` `Imphash` `IntegrityLevel` `GrantedAccess` `AccessMask` `AccessList` `ObjectClass` `ObjectType` `Attributes` `Action` `Status` `SubStatus` `Reason` `LogonType` `AuthenticationPackageName` `TicketEncryptionType` `TicketOptions` `SidHistory` `AllowedToDelegateTo` `CertThumbprint` `PackageFullName` `sc-status` `eventSource` `eventName` `eventType` `errorCode` `userIdentity.type` `responseElements` `QueryResults` `OpNum` |
| Microsoft tables | The attacker types it | `ProcessCommandLine` `InitiatingProcessCommandLine` `InitiatingProcessParentCommandLine` `ProcessVersionInfoOriginalFileName` `ProcessVersionInfoProductName` `ProcessVersionInfoCompanyName` `InitiatingProcessVersionInfoOriginalFileName` `InitiatingProcessVersionInfoProductName` `InitiatingProcessVersionInfoCompanyName` `UserAgent` `HttpUserAgent` `HttpUserAgentOriginal` `UserAgentOriginal` `RequestURL` `RequestClientApplication` `RemoteUrl` `Url` `DnsQuery` `RegistryValueData` `RegistryValueName` `Subject` `SenderDisplayName` `AppDisplayName` `InitiatedByDisplayName` `EventMessage` `AdditionalFields` `Hostname` `SrcHostname` |
| Microsoft tables | The attacker picks it by renaming, copying or choosing a folder | `FileName` `FolderPath` `PreviousFileName` `PreviousFolderPath` `InitiatingProcessFileName` `InitiatingProcessFolderPath` `InitiatingProcessParentFileName` `RegistryKey` `ActingProcessName` `ParentProcessName` `TargetProcessName` `Process` `NewProcessName` `ObjectName` |
| Microsoft tables | The attacker has it after taking over that account, host or address | `AccountName` `AccountUpn` `AccountSid` `AccountDomain` `AccountObjectId` `InitiatingProcessAccountName` `InitiatingProcessAccountSid` `InitiatingProcessAccountUpn` `InitiatingUserPrincipalName` `UserPrincipalName` `UserId` `UserIdentityArn` `UserIdentityUserName` `SessionIssuerUserName` `Caller` `CallerIpAddress` `CallerIPAddress` `ActorUsername` `TargetUsername` `TargetUserName` `SubjectUserName` `SubjectUserSid` `Account` `Computer` `DeviceName` `DeviceId` `IPAddress` `IpAddress` `ClientIP` `ClientIp` `SrcIpAddr` `DstIpAddr` `SrcPortNumber` `DstPortNumber` `SourceIP` `DestinationIP` `DestinationPort` `RemoteIP` `RemotePort` `LocalIP` `SourceIpAddress` `AppId` `ApplicationId` `ServicePrincipalId` `SenderFromAddress` `SenderFromDomain` `RecipientEmailAddress` |
| Microsoft tables | The platform sets it | `ActionType` `OperationName` `OperationNameValue` `Operation` `EventID` `EventName` `EventSource` `EventType` `EventSubType` `ResultType` `ResultDescription` `ResultReason` `Result` `Status` `ActivityStatusValue` `DvcAction` `DeviceAction` `DeliveryAction` `EmailDirection` `LogonType` `AccountType` `UserType` `UserIdentityType` `Category` `Severity` `RiskState` `RiskLevelDuringSignIn` `RiskLevelAggregated` `ConditionalAccessStatus` `AuthenticationRequirement` `IsInteractive` `AutonomousSystemNumber` `Location` `LocationDetails` `Country` `NetworkLocationDetails` `NetworkProtocol` `Protocol` `LoginResult` `SHA1` `SHA256` `MD5` `InitiatingProcessSHA256` `InitiatingProcessSignatureStatus` `InitiatingProcessSignerType` `InitiatingProcessIntegrityLevel` `ProcessIntegrityLevel` `ProcessTokenElevation` `ObjectClass` `ProviderName` `Type` |
| Splunk CIM | The attacker types it | `process` `parent_process` `process_command_line` `original_file_name` `service_name` `registry_value_data` `registry_value_name` `http_user_agent` `http_referrer` `url` `url_domain` `uri_path` `uri_query` `http_method` `query` `userAgent` `subject` `src_nt_host` `message` |
| Splunk CIM | The attacker picks it by renaming, copying or choosing a folder | `process_name` `process_path` `process_exec` `process_current_directory` `parent_process_name` `parent_process_path` `parent_process_exec` `file_name` `file_path` `registry_path` `registry_key_name` `service_path` `service_exec` `loaded_file_path` |
| Splunk CIM | The attacker has it after taking over that account, host or address | `user` `user_id` `src_user` `src_user_id` `dest_user` `src` `src_ip` `src_port` `src_mac` `dest` `dest_ip` `dest_port` `dest_mac` `dvc` `user_agent_id` `src_zone` `sender` `recipient` |
| Splunk CIM | The platform sets it | `action` `status` `status_code` `signature` `signature_id` `vendor_product` `eventtype` `sourcetype` `app` `authentication_method` `signature_version` `process_integrity_level` `process_hash` `file_hash` `dest_category` `src_category` `user_category` `record_type` `reply_code` `bytes_in` `bytes_out` `transport` `direction` `is_interactive` `severity` |

| Field | Note |
|---|---|
| `process.pe.original_file_name` | Set by whoever builds the file. A renamed system program keeps it. |
| `process.name` | process.executable with a protected folder is harder to borrow. |
| `process.executable` | Holder if the folder needs admin rights, for example `C:\Windows\System32`. |
| `source.ip` | An address behind a shared proxy or cloud is available to anyone. |
| `process.code_signature.subject_name` | Only with process.code_signature.trusted. A signer’s name alone can be made up. |
| `source.as.organization.name` | A cloud provider’s network is open to every customer of it. |
| `aws.cloudtrail.user_identity.invoked_by` | Set by AWS when a service makes the call. |
| `cs-user-agent` | Free text. |
| `app` | Depends on the add-on. |
| `AppDisplayName` | Anyone can register an application under any name. AppId is the one to use. |
| `azure.signinlogs.properties.app_display_name` | Anyone can register an application under any name. app_id is the one to use. |
| `file.path` | Holder if the folder needs admin rights. |
