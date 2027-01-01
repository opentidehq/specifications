#!/usr/bin/env python3
"""Tests for the detection MIR: specs/mir.md, its schema, its fixtures and the reference evaluator."""

from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path

import mir_reference as mir
import mir_regex

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "mir"
SPEC = (ROOT / "specs" / "mir.md").read_text(encoding="utf-8")
PICKS = ("first", "last", 3)


def fixtures(kind: str) -> list[tuple[str, dict]]:
    return [(p.stem, json.loads(p.read_text(encoding="utf-8"))) for p in sorted((FIXTURES / kind).glob("*.json"))]


def plain(value: object) -> object:
    """A result whose whole reals read as an ``int``. No other digit is let go: a sum is added exactly."""
    if isinstance(value, float):
        return int(value) if value.is_integer() else value
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    return [plain(v) for v in value] if isinstance(value, list) else value


def table(found: list[dict], expected: list[dict]) -> list[str]:
    """Rows as sorted text; columns, and the time of an alert, are compared only where the fixture gives them."""
    given = [part for part in ("columns", "at") if any(part in row for row in expected)]
    return sorted(json.dumps(plain([row["events"], *(row[part] for part in given)]), sort_keys=True) for row in found)


def named(part: object) -> set[str]:
    """Every property name and enumerated string of a JSON Schema."""
    if isinstance(part, list):
        return set().union(*map(named, part)) if part else set()
    if not isinstance(part, dict):
        return set()
    names = {v for v in [*part.get("enum", []), part.get("const")] if isinstance(v, str)}
    if isinstance(part.get("properties"), dict):
        names |= set(part["properties"])
        return names | named(list(part["properties"].values())) | named([v for k, v in part.items() if k != "properties"])
    return names | named([v for k, v in part.items() if k not in ("enum", "const")])


def explained(form: dict) -> dict:
    """A canonical form with a reason again wherever a module must say one: nothing else keeps it from being a module."""
    form = copy.deepcopy(form)
    for part in [*(p for p in mir.nodes(form) if "open" in p and "id" in p), *form.get("bounds", [])]:
        part["reason"] = "r"
    return form


class MirTests(unittest.TestCase):
    def test_valid_fixtures_give_their_rows_whatever_the_engine_picks(self) -> None:
        for name, case in fixtures("valid"):
            self.assertEqual(mir.check(case["module"]), [], name)
            self.assertEqual(mir.check(case["trace"], "trace"), [], name)
            base = case.get("environment", {})
            self.assertEqual(mir.check(base, "environment"), [], name)
            for expected in case["expect"]:
                for pick in [base["pick"]] if "pick" in base else PICKS:
                    environment = {**base, "pick": pick, "open": {**base.get("open", {}), **expected.get("open", {})}}
                    got = mir.evaluate(case["module"], case["trace"], environment)
                    for part in ("rows", "alerts"):
                        if part in expected:
                            with self.subTest(fixture=name, pick=pick, part=part):
                                want = [{"columns": {}, **row} for row in expected[part]]
                                self.assertEqual(table(got[part], expected[part]), table(want, expected[part]))

    def test_regular_expressions_match_what_the_real_engines_match(self) -> None:
        cases = json.loads((FIXTURES / "regular-expressions.json").read_text(encoding="utf-8"))
        for case in cases["matches"]:
            with self.subTest(**{k: v for k, v in case.items() if k != "matches"}):
                dialect, text, whole = case["dialect"], case["text"], case.get("whole", False)
                every, how = dialect != "oniguruma" and not case.get("first"), (case.get("flags", ""), case.get("case", "exact"))
                tree, groups, _ = mir_regex.read(dialect, case["pattern"], *how, True, every)
                found = [[s and list(s) for s in m] for m in mir_regex.matches(dialect, tree, groups, text, mir.alike, whole)]
                self.assertEqual(found if every else found[:1], case["matches"])
                # A test sees no group, and reads the pattern without them.
                tree, groups, _ = mir_regex.read(dialect, case["pattern"], *how, False, False)
                first = next(mir_regex.matches(dialect, tree, groups, text, mir.alike, whole), None)
                self.assertEqual(first and list(first[0]), case["matches"][0][0] if case["matches"] else None)
        self.assertEqual({c["dialect"] for c in cases["matches"]}, set(mir_regex.DIALECTS))
        for case in cases["refused"]:
            with self.subTest(**case), self.assertRaises(mir_regex.NotRead):
                mir_regex.read(case["dialect"], case["pattern"], case.get("flags", ""), "exact", True, case["dialect"] != "oniguruma")

    def test_a_pattern_that_is_not_read_is_refused_and_not_guessed(self) -> None:
        case = json.loads((FIXTURES / "valid" / "regex-whole.json").read_text(encoding="utf-8"))
        test = case["module"]["plans"]["main"]["where"]
        for change in ({"values": [{"const": "a**"}]}, {"case": "full"}, {"dialect": "lucene", "flags": "m"}):
            test_before = dict(test)
            test.update(change)
            with self.subTest(**change), self.assertRaisesRegex(mir.BadModule, "is not read"):
                mir.evaluate(case["module"], case["trace"], {"pick": "first"})
            test.clear()
            test.update(test_before)

    def test_a_pattern_that_is_not_read_is_refused_also_where_no_row_reaches_it(self) -> None:
        def regex(pattern: str, dialect: str) -> dict:
            return {"test": {"field": "x"}, "op": "regex", "dialect": dialect, "case": "exact", "span": "part", "values": [{"const": pattern}], "missing": False}

        source = {"node": "source", "name": "events"}
        capture = {"call": "capture", "args": [{"field": "x"}], "pattern": "a**", "dialect": "re2", "case": "exact"}
        mains = [{"node": "filter", "input": source, "where": regex(p, d)} for p, d in (("a**", "re2"), ("[[:alpha:]]", "java"), ("[[:alpha:]]", "oniguruma"))]
        mains.append({"node": "map", "input": source, "set": [["y", {"choose": [[{"lit": False}, capture]]}]]})
        every = {**capture, "pattern": "(?<n>a)", "dialect": "oniguruma", "group": "named", "all": True}
        mains.append({"node": "map", "input": source, "set": [["y", every]]})
        for main in mains:
            module = {"mir": "1.0", "language": "test", "profile": "test/1", "plans": {"main": main}, "alert": None}
            self.assertEqual(mir.check(module), [])
            with self.subTest(main=main), self.assertRaisesRegex(mir.BadModule, "is not read"):
                mir.evaluate(module, {"now": "2026-01-01T12:00:00Z", "events": []})

    def test_what_does_not_fit_is_refused_in_a_trace_and_an_environment(self) -> None:
        def event(**more: object) -> dict:
            return {"now": "2026-01-01T12:00:00Z", "events": [{"id": "a", "source": "events", "time": "2026-01-01T11:00:00Z", "fields": {}, **more}]}

        self.assertEqual(mir.check(event(), "trace"), [])
        for trace in (event(fields={"n": float("inf")}), event(fields={"n": 10**400}), event(time="9999-12-31T23:59:59Z")):
            with self.subTest(trace=trace):
                self.assertNotEqual(mir.check(trace, "trace"), [])
        self.assertNotEqual(mir.check({"references": {"t": [{"n": float("inf")}]}}, "environment"), [])

    def test_invalid_fixtures_are_refused_for_their_reason(self) -> None:
        for name, case in fixtures("invalid"):
            with self.subTest(fixture=name):
                self.assertIn(case["says"], "\n".join(mir.check(case["module"])))

    def test_an_answer_and_a_value_that_are_none_are_refused(self) -> None:
        case = json.loads((FIXTURES / "valid" / "open-any-duration.json").read_text(encoding="utf-8"))
        for answer in ({"value": 3600}, {"value": "-1h"}, {"value": {"open": "any"}}, 0):
            with self.subTest(answer=answer), self.assertRaisesRegex(mir.NoAnswer, "does not take"):
                mir.evaluate(case["module"], case["trace"], {"open": {"window": answer}})
        # Wrapped as no answer is, or without a value: at a limit, and at an order.
        wrapped = ({}, {"open": ["1h"], "id": "o"}, {"value": "1h", "from": "rule"}, {"value": {"value": "1h", "from": "rule"}}, {"value": {"open": ["1h"], "id": "o", "reason": "r"}})
        for answer in wrapped:
            with self.subTest(answer=answer), self.assertRaisesRegex(mir.NoAnswer, "does not take"):
                mir.evaluate(case["module"], case["trace"], {"open": {"window": answer}})
        order = {"open": "any", "id": "o", "reason": "r"}
        keep = {"node": "keep", "input": {"node": "values", "columns": [], "rows": []}, "n": 1, "order": order}
        module = {"mir": "1.0", "language": "test", "profile": "test/1", "plans": {"main": keep}, "alert": None}
        for answer in ({}, {"value": {"open": [[]], "id": "p", "reason": "r"}}, {"value": {"value": [], "from": "rule"}}):
            with self.subTest(order=answer), self.assertRaisesRegex(mir.NoAnswer, "does not take"):
                mir.evaluate(module, case["trace"], {"open": {"o": answer}})
        event = {"id": "e", "source": "events", "time": "2026-01-01T00:00:00Z", "fields": {}}
        for change, says in (
            ({"fields": {"n": float("inf")}}, "beyond the greatest double"),
            ({"time": "2500-01-01T00:00:00Z"}, "not a time"),
            ({"fields": {"t": {"type": "duration", "value": "100000w"}}}, "not a duration"),
        ):
            with self.subTest(says=says):
                self.assertIn(says, "\n".join(mir.check({"now": event["time"], "events": [{**event, **change}]}, "trace")))
        self.assertIn("not a time", "\n".join(mir.check({"references": {"r": [{"t": {"type": "time", "value": "soon"}}]}}, "environment")))

    def test_what_nests_deeper_than_the_evaluator_reads_gives_no_answer(self) -> None:
        nested = {"call": "parse_json", "args": [{"const": "[" * 100_000 + "]" * 100_000}]}
        main = {"node": "map", "input": {"node": "values", "columns": [], "rows": [[]]}, "set": [["x", nested]]}
        module = {"mir": "1.0", "language": "test", "profile": "test/1", "plans": {"main": main}, "alert": None}
        self.assertEqual(mir.check(module), [])
        with self.assertRaisesRegex(mir.NoAnswer, "nests deeper"):
            mir.evaluate(module, {"now": "2026-01-01T12:00:00Z", "events": []})

    def test_canonical_form_keeps_the_meaning_and_is_stable(self) -> None:
        for name, case in fixtures("valid"):
            with self.subTest(fixture=name):
                form = mir.canonical(case["module"])
                self.assertEqual(mir.canonical(form), form)
                self.assertEqual(mir.check(explained(form)), [])
                environment = {"pick": "first", **case.get("environment", {}), **{k: v for k, v in case["expect"][0].items() if k == "open"}}
                self.assertEqual(
                    mir.evaluate(form, case["trace"], environment)["rows"],
                    mir.evaluate(case["module"], case["trace"], environment)["rows"],
                )

    def test_canonical_form_keeps_names_and_constants(self) -> None:
        plans = {"main": {"node": "ref", "plan": "at"}, "at": {"node": "values", "columns": [], "rows": [], "at": [0, 1]}}
        form = mir.canonical({"plans": plans})
        self.assertEqual(form["plans"]["at"], {"node": "values", "columns": [], "rows": []})
        self.assertEqual(mir.canonical({"const": {"reason": 1}}), {"const": {"reason": 1}})
        self.assertEqual(mir.canonical({"name": "n", "agg": "sum", "empty": {"at": 1}})["empty"], {"at": 1})

    def test_canonical_text_keeps_every_number(self) -> None:
        for value, text in (
            (1, "1"), (1.0, "1.0"), (-0.0, "-0.0"), (2**53 + 1, "9007199254740993"), (0.1, "0.1"), (-1.5, "-1.5"),
            (1e21, "1e+21"), (1e20, "100000000000000000000.0"), (1e-6, "0.000001"), (1.5e-7, "1.5e-7"),
        ):  # fmt: skip
            self.assertEqual(mir.canonical_text(value), text)
            self.assertIs(type(json.loads(text)), type(value))
            self.assertEqual(repr(json.loads(text)), repr(value))
        self.assertEqual(mir.canonical_text({"\ufb33": 1, "\U0001f600": [True, None], "\r": "\x7f/"}), '{"\\r":"\x7f/","\U0001f600":[true,null],"\ufb33":1}')

    def test_the_modules_written_in_the_spec_are_well_formed(self) -> None:
        modules = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", SPEC, re.S)]
        self.assertGreaterEqual(len(modules), 2)
        for module in modules:
            self.assertEqual(mir.check(module), [])

    def test_the_spec_explains_every_name_of_the_schema(self) -> None:
        schema = json.loads(mir.SCHEMA.read_text(encoding="utf-8"))
        words = set(re.findall(r"[A-Za-z0-9_.]+", SPEC))
        unexplained = {n for n in named(schema) if re.fullmatch(r"[a-z][a-z0-9_]*", n) and n not in words}
        self.assertEqual(unexplained, set())

    def test_every_node_of_the_schema_has_a_fixture(self) -> None:
        schema = json.loads(mir.SCHEMA.read_text(encoding="utf-8"))
        used = {n["node"] for _, case in fixtures("valid") for n in mir.nodes(case["module"]) if "node" in n}
        text = json.dumps(schema)
        missing = {n for n in re.findall(r"^\| `([a-z]+)` \|", SPEC, re.M) if f'"node": {{"const": "{n}"}}' in text} - used
        self.assertEqual(missing, set())

    def test_position_of_a_filter(self) -> None:
        source = {"node": "source", "name": "events"}
        kept = {"node": "filter", "input": source, "where": {"lit": True}}

        def positions(main: dict) -> dict[str, tuple[str, ...]]:
            return dict(mir.positions({"mir": "1.0", "plans": {"main": main}, "alert": None}))

        self.assertEqual(positions(kept), {"plans.main.where": ()})
        self.assertEqual(positions({"node": "union", "inputs": [kept, source]}), {"plans.main.inputs[0].where": ("branch",)})
        anti = {"node": "join", "kind": "anti", "left": kept, "right": kept, "on": [], "missing_key": "drop"}
        self.assertEqual(positions(anti), {"plans.main.left.where": (), "plans.main.right.where": ("forbidden",)})
        left = {**anti, "kind": "left"}
        self.assertEqual(positions(left)["plans.main.right.where"], ("optional",))
        count = {"node": "group", "input": kept, "keys": [], "aggs": [], "on_empty": "row"}
        self.assertEqual(positions(count)["plans.main.input.where"], ("optional",))
        self.assertEqual(positions({**count, "on_empty": "none"})["plans.main.input.where"], ())
        box = {"node": "box", "box": "score", "why": "closed", "inputs": [kept]}
        self.assertEqual(positions(box)["plans.main.inputs[0].where"], ("optional",))
        self.assertEqual(positions({**box, "rows": "some"})["plans.main.inputs[0].where"], ())
        limit = {"test": {"field": "n"}, "op": "gt", "values": [{"scalar": kept, "column": "most"}], "missing": False}
        over = positions({"node": "filter", "input": source, "where": limit})
        self.assertEqual(over, {"plans.main.where": (), "plans.main.where.values[0].scalar.where": ("optional",)})

    def test_missing_in_place(self) -> None:
        def test(missing: object, **more: object) -> dict:
            return {"test": {"field": "a"}, "op": "eq", "values": [{"const": "x"}], "missing": missing, **more}

        def said(where: dict, of: dict) -> bool | None:
            return mir.missing_in_place(where, of)

        keeps, drops, unknown, both = test(True), test(False), test("unknown"), test(False, values=[{"field": "b"}], both_missing=True)
        self.assertEqual([said(t, t) for t in (keeps, drops, unknown)], [True, False, False])
        with self.subTest("a conjunct is looked at alone, an alternative is not"):
            self.assertEqual([said({"all": [keeps, drops]}, t) for t in (keeps, drops)], [True, False])
            self.assertEqual([said({"any": [keeps, drops]}, t) for t in (keeps, drops)], [True, None])
        with self.subTest("a negation keeps the unknown, settle does not"):
            self.assertEqual([said({"not": t}, t) for t in (keeps, drops, unknown)], [False, True, False])
            self.assertIs(said({"not": {"settle": unknown}}, unknown), True)
        with self.subTest("a test of no values does not ask what is missing"):
            none = [test("unknown", values=[], match=m, negated=n) for m in ("any", "all") for n in (False, True)]
            self.assertEqual([said(t, t) for t in none], [False, True, True, False])
        with self.subTest("a value it compares with may be missing too"):
            self.assertIs(said(both, both), None)
            self.assertIs(said(constant := test(False, both_missing=True), constant), False)
        with self.subTest("a constant that is certainly missing never asks `missing`, and an empty list is not missing"):
            of = lambda value, **more: test(False, values=[{"const": value}], both_missing=True, **more)  # noqa: E731
            certain = (of(None), of(["a", None]), of(["a", "b"], elements="single"))
            never = (of([]), of([], elements="single"), of(["a", "b"]), of([None, None], elements="whole"))
            self.assertEqual([said(t, t) for t in certain], [True, True, True])
            self.assertEqual([said(t, t) for t in never], [False, False, False, False])
            self.assertIs(said(either := of(["a", "b"], elements={"open": ["any", "single"], "id": "o", "reason": "r"}), either), None)
        with self.subTest("an open outcome may be any of its candidates"):
            wide, narrow = ({**drops, "missing": {"open": of, "id": "o", "reason": "r"}} for of in ([True, False], [False, "unknown"]))
            self.assertEqual([said(t, t) for t in (wide, narrow)], [None, False])
        with self.subTest("the value is missing in one element"):
            inner = {"as": "x", "where": drops}
            self.assertEqual([said({name: {"field": "l"}, **inner}, drops) for name in ("some", "every")], [None, False])


if __name__ == "__main__":
    unittest.main()
