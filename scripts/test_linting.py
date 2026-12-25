#!/usr/bin/env python3
"""Tests for specs/linting.md: the catalogue, its pages, the settings, the levels and the allow comments."""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

import lint_reference as ref
import mir_reference as mir

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "linting"
SPEC = (ROOT / "specs" / "linting.md").read_text(encoding="utf-8")
RFC = (ROOT / "rfcs" / "0048-linting.md").read_text(encoding="utf-8")
PAGES = ref.PAGES
LANGUAGES = {"kql", "spl", "esql", "eql", "kuery", "sigma", "yaml", "toml"}


def load(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


class Catalogue(unittest.TestCase):
    def test_every_lint_is_whole(self) -> None:
        text = (ROOT / "lints" / "catalogue.toml").read_text(encoding="utf-8")
        self.assertEqual(text.count("[[lints]]"), len(ref.CATALOGUE), "a code is listed twice")
        for code, lint in ref.CATALOGUE.items():
            with self.subTest(code):
                self.assertRegex(code, r"^[a-z][a-z0-9_]*$")
                self.assertNotIn(code, ref.GROUPS)
                self.assertEqual(set(lint) - {"cases", "yields_to"}, {"code", "group", "check", "level", "judged", "needs", "rfc", "summary"})
                self.assertIn(lint["group"], ref.GROUPS)
                self.assertIn(lint["check"], ref.CHECKS)
                self.assertIn(lint["level"], ref.LEVELS[:4])
                self.assertIn(lint["judged"], ("block", "object", "workspace"))
                self.assertTrue(lint["needs"] and set(lint["needs"]) <= {"rule", "query", "mir", "visibility", "snapshot", "tenant"})
                for case in lint.get("cases", []):
                    self.assertEqual(set(case), {"when", "level"})
                    self.assertIn(case["level"], ref.LEVELS[:4])
                for other in lint.get("yields_to", []):
                    self.assertIn(other, ref.CATALOGUE)
                    self.assertNotIn(code, ref.CATALOGUE[other].get("yields_to", []))
                self.assertTrue(lint["rfc"] == "shipped" or list((ROOT / "rfcs").glob(f"{lint['rfc']}-*.md")) or lint["rfc"] == "0046")

    def test_every_lint_of_an_accepted_rfc_has_a_page(self) -> None:
        own = {code for code, lint in ref.CATALOGUE.items() if lint["rfc"] in ("0044", "0048") and not code.startswith("allow_")}
        self.assertLessEqual(own, set(PAGES))
        self.assertLessEqual(set(PAGES), set(ref.CATALOGUE))

    def test_pages(self) -> None:
        for code, page in PAGES.items():
            with self.subTest(code):
                self.assertEqual(page["code"], code)
                self.assertEqual({"title", "why", "how", "fix", "ignore", "finds", "accepts"} - set(page), set())
                for example in page["finds"] + page["accepts"]:
                    self.assertIn(example["language"], LANGUAGES)
                    self.assertTrue(example["text"].strip() and example["note"])
                self.assertFalse({e["text"] for e in page["finds"]} & {e["text"] for e in page["accepts"]})
                for old in [old for codes in page.get("replaces", {}).values() for old in codes]:
                    self.assertEqual(ref.CATALOGUE[old]["group"], ref.CATALOGUE[code]["group"])

    def test_a_lint_from_an_ade_class_credits_the_framework(self) -> None:
        evasion = (ROOT / "specs" / "evasion.md").read_text(encoding="utf-8")
        classes = re.findall(r"^\| (\d-\d\d) \| ([^|]+) \| ([^|]+) \|", evasion, re.M)
        self.assertEqual(len(classes), 17)
        for code, page in PAGES.items():
            own = [(number, name) for number, name, codes in classes if f"`{code}`" in codes]
            if ref.CATALOGUE[code]["group"] != "evasion" and code != "query_never_matches":
                continue
            self.assertTrue(own, f"{code}: no ADE class")
            for text in ("Adversarial-Detection-Engineering-Framework)", "Nikolas Bielski", "Daniel Koifman", "MIT licence", *(f"{name} (ADE{number})" for number, name in own)):
                self.assertIn(text, page.get("credit", ""), code)

    def test_a_warning_rests_on_evidence(self) -> None:
        for code, page in PAGES.items():
            if ref.CATALOGUE[code]["level"] in ("warning", "error"):
                enough = False
                for corpus in page["evidence"]:
                    if corpus.get("read"):
                        self.assertGreaterEqual(corpus["real"] / corpus["read"], 0.8, code)
                        enough |= corpus["read"] >= min(20, corpus.get("hits", 20))
                self.assertTrue(enough, f"{code}: too few findings were read for a warning")

    def test_the_spec_and_the_rfc_name_the_same_lints(self) -> None:
        evasion = (ROOT / "specs" / "evasion.md").read_text(encoding="utf-8")
        for code in PAGES:
            self.assertIn(f"`{code}`", RFC + evasion, code)
        for group in ref.GROUPS:
            self.assertRegex(SPEC, rf"\| `{group}` \|")
        for level in ref.LEVELS:
            self.assertRegex(SPEC, rf"\| `{level}` \|")
        for key in (*ref.OBJECT_KEYS, *ref.BLOCK_KEYS):
            self.assertRegex(SPEC, rf"\| `{key}` \|")

    def test_the_spec_counts_the_catalogue(self) -> None:
        self.assertIn(f"{len(ref.CATALOGUE)} lints", SPEC)
        self.assertIn(f"{len(PAGES)} pages", SPEC)


class Settings(unittest.TestCase):
    def test_valid(self) -> None:
        for path in sorted((FIXTURES / "valid").glob("*.toml")):
            self.assertEqual(ref.faults(load(path)), [], path.name)

    def test_invalid(self) -> None:
        seen = set()
        for path in sorted((FIXTURES / "invalid").glob("*.toml")):
            expected = path.read_text(encoding="utf-8").splitlines()[0].removeprefix("# expect: ")
            self.assertEqual([code for code, _ in ref.faults(load(path))], [expected], path.name)
            seen.add(expected)
        table = set(re.findall(r"^\| `(lint_[a-z_]+)` \| error \|", SPEC, re.M))
        self.assertEqual(seen, table)

    def test_the_complete_file_is_the_fixture(self) -> None:
        block = re.search(r"### The complete file\n.*?```toml\n(.*?)```", SPEC, re.S)
        assert block
        self.assertEqual(tomllib.loads(block.group(1)), load(FIXTURES / "valid" / "complete.toml"))

    def test_every_toml_example_is_valid(self) -> None:
        for text in (SPEC, RFC):
            for block in re.findall(r"```toml\n(# \.opentide/configurations/lint\.toml\n.*?)```", text, re.S):
                self.assertEqual(ref.faults(tomllib.loads(block)), [], block)

    def test_resolution(self) -> None:
        for path in sorted((FIXTURES / "resolution").glob("*.toml")):
            case = load(path)
            config = load(path.parent / case["config_file"]) if "config_file" in case else case["config"]
            self.assertEqual(ref.faults(config), [], path.name)
            for one in case["case"]:
                with self.subTest(f"{path.name}: {one['name']}"):
                    if "places" in one:
                        places = [{"rule": case["rules"][rule], "platform": platform, "allowed": bool(allowed)} for rule, platform, *allowed in one["places"]]
                        found = ref.resolve_places(ref.merge(config), one["code"], places, one["needs"], one.get("case")) or {}
                    else:
                        found = ref.resolve(ref.merge(config), one["code"], case["rules"][one["rule"]], one.get("platform"), one.get("case"), one.get("language"))
                    self.assertEqual(found, one["expect"])

    def test_a_workspace_finding_is_one_with_its_places(self) -> None:
        for case in json.loads((FIXTURES / "workspace" / "places.json").read_text(encoding="utf-8"))["cases"]:
            with self.subTest(case["name"]):
                self.assertEqual(ref.fold(case["found"], case["needs"]), case["expect"])

    def test_layers_merge_by_name(self) -> None:
        first = {"codes": {"tests": "off"}, "overrides": [{"name": "a", "conditions": {"status": ["X"]}, "codes": {"tests": "error"}, "allow": False}, {"name": "b", "conditions": {"status": ["Y"]}, "codes": {"tests": "info"}}]}
        second = {"queries": {"codes": {"result_recomputed": "off"}}, "overrides": [{"name": "a", "conditions": {"status": ["Z"]}, "codes": {"noise": "off"}}, {"name": "c", "conditions": {"status": ["Y"]}, "codes": {"tests": "off"}}]}
        merged = ref.merge(first, second)
        self.assertEqual(merged["codes"], {"tests": "off", "result_recomputed": "off"})
        self.assertEqual([entry["name"] for entry in merged["overrides"]], ["a", "b", "c"])
        self.assertEqual(merged["overrides"][0], second["overrides"][0])

    def test_strict(self) -> None:
        for levels, plain, strict in ((["error"], False, True), (["warning"], False, True), (["advisory", "info"], False, False), ([], False, False)):
            self.assertEqual((ref.fails(levels, False), ref.fails(levels, True)), (plain, strict))


class Allow(unittest.TestCase):
    def test_cases(self) -> None:
        cases = json.loads((FIXTURES / "allow" / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual({case["file"] for case in cases}, {path.name for path in (FIXTURES / "allow").glob("*.yaml")})
        plain = lambda found: sorted((f["code"], f["line"]) for f in found)  # noqa: E731
        for case in cases:
            with self.subTest(case["file"]):
                stay, allowed = ref.allow((FIXTURES / "allow" / case["file"]).read_text(encoding="utf-8"), case["findings"], set(case["ran"]) if "ran" in case else None)
                self.assertEqual(plain(stay), plain(case["stay"]))
                self.assertEqual(plain(allowed), plain(case["allowed"]))
                self.assertTrue(all(f["reason"] for f in allowed))


class Findings(unittest.TestCase):
    def test_modules(self) -> None:
        for path in sorted((FIXTURES / "findings").glob("*.json")):
            case = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(path.stem):
                self.assertEqual(mir.check(case["module"]), [])
                if "reference" not in case:
                    self.assertEqual(ref.lint(case["module"], case.get("folds"), case.get("arrival")), case["expect"])
                if "trace" in case:
                    rows = mir.evaluate(case["module"], case["trace"])["rows"]
                    self.assertEqual(sorted(e for e in {e for row in rows for e in row["events"]} if e in case["alerts_on"]), case["alerts_on"])
                    self.assertEqual(bool(rows), bool(case["alerts_on"]))


if __name__ == "__main__":
    unittest.main()
