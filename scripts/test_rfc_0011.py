#!/usr/bin/env python3
"""Consistency tests for RFC 0011 (signal reuse) and specs/objects/objective-1.1.md.

`Workspace` below is a reference reading of the rules of objective::1.1: the
signal library, the binding checks and their precedence, effective signals,
direct and indirect coverage, and the MISP relations of an objective. It is
not the opentide implementation. It must reproduce
fixtures/cross-object/signal-reuse/expected.json, which was written by hand
from the spec.
"""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from object_fixtures import load_vocabularies, validate_fixture_file

ROOT = Path(__file__).resolve().parents[1]
RFC = ROOT / "rfcs" / "0011-signal-reuse.md"
SPEC = ROOT / "specs" / "objects" / "objective-1.1.md"
SPEC_1_0 = ROOT / "specs" / "objects" / "objective-1.0.md"
VALIDATION = ROOT / "specs" / "validation.md"
FIXTURES = ROOT / "fixtures" / "cross-object" / "signal-reuse"

TLP_ORDER = ["clear", "green", "amber", "amber+strict", "red"]
DEFINITION_FIELDS = {
    "name", "uuid", "description", "severity", "methodology", "entities",
    "data", "effort", "detectors", "examples", "parent",
}
# Every code a binding or a signal definition can raise, in precedence order
# for one entry (RFC 0011, "Validation codes").
BINDING_CODES = [
    "binding_requires_1_1",
    "signal_entry_mixed",
    "invalid_uuid",
    "invalid_ref",
    "self_signal",
    "duplicate_signal",
    "signal_tlp",
]
ALL_CODES = [*BINDING_CODES, "duplicate_id"]
RETIRED = ["unresolved_signal", "duplicate_signal_uuid"]


@dataclass
class Definition:
    uuid: str
    owner: str
    tlp: str


@dataclass
class Workspace:
    """Objects of one fixture workspace, read in index order (paths in byte order)."""

    root: Path
    docs: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    library: dict[str, Definition] = field(default_factory=dict)
    diagnostics: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        paths = sorted(self.root.rglob("*.yaml"), key=lambda p: p.relative_to(self.root).as_posix().encode())
        for path in paths:
            self.docs.append((path.relative_to(self.root).as_posix(), yaml.safe_load(path.read_text())))
        self._index()
        for rel, doc in self.objectives():
            self._check(rel, doc)
        self.diagnostics.sort(key=lambda d: (d["file"], d["path"]))

    @staticmethod
    def family(doc: dict[str, Any]) -> str:
        return doc["metadata"]["schema"].split("::")[0]

    def objectives(self) -> list[tuple[str, dict[str, Any]]]:
        return [(rel, doc) for rel, doc in self.docs if self.family(doc) == "objective"]

    def objective(self, uuid: str) -> dict[str, Any] | None:
        for _, doc in self.objectives():
            if doc["metadata"]["uuid"].lower() == uuid:
                return doc
        return None

    def _index(self) -> None:
        seen: set[str] = set()
        for rel, doc in self.docs:
            own = doc["metadata"]["uuid"].lower()
            seen.add(own)
            if self.family(doc) != "objective":
                continue
            for i, entry in enumerate(doc["objective"]["signals"]):
                if "reuse" in entry:
                    continue
                uuid = entry["uuid"].lower()
                if uuid in seen:
                    self.diagnostics.append({"file": rel, "path": f"objective.signals[{i}].uuid", "code": "duplicate_id"})
                    continue
                seen.add(uuid)
                self.library[uuid] = Definition(uuid, own, doc["metadata"]["tlp"])

    def _check(self, rel: str, doc: dict[str, Any]) -> None:
        schema = doc["metadata"]["schema"]
        own = doc["metadata"]["uuid"].lower()
        rank = TLP_ORDER.index(doc["metadata"]["tlp"])
        effective: set[str] = set()

        def report(path: str, code: str) -> None:
            self.diagnostics.append({"file": rel, "path": path, "code": code})

        for i, entry in enumerate(doc["objective"]["signals"]):
            at = f"objective.signals[{i}]"
            if "reuse" not in entry:
                effective.add(entry["uuid"].lower())
                parent = entry.get("parent")
                if schema == "objective::1.1" and parent and parent.lower() not in self.library:
                    report(f"{at}.parent", "invalid_ref")
                continue
            if schema == "objective::1.0":
                report(f"{at}.reuse", "binding_requires_1_1")
            elif DEFINITION_FIELDS & set(entry):
                report(at, "signal_entry_mixed")
            target = self.library.get(str(entry["reuse"]).lower())
            if schema == "objective::1.0" or DEFINITION_FIELDS & set(entry):
                continue
            if target is None:
                report(f"{at}.reuse", "invalid_ref")
            elif target.owner == own:
                report(f"{at}.reuse", "self_signal")
            elif target.uuid in effective:
                report(f"{at}.reuse", "duplicate_signal")
            elif rank < TLP_ORDER.index(target.tlp):
                report(f"{at}.reuse", "signal_tlp")
            if target is not None:
                effective.add(target.uuid)

    def effective_signals(self, doc: dict[str, Any]) -> list[str]:
        out: list[str] = []
        for entry in doc["objective"]["signals"]:
            uuid = str(entry.get("reuse", entry.get("uuid"))).lower()
            if uuid in self.library and uuid not in out:
                out.append(uuid)
        return out

    def coverage(self, rule: dict[str, Any]) -> dict[str, Any] | None:
        model = str(rule.get("detection_model") or "").lower()
        direct = self.objective(model)
        if direct is not None:
            scope, signals = None, self.effective_signals(direct)
        elif model in self.library:
            direct = self.objective(self.library[model].owner)
            scope, signals = model, [model]
        else:
            return None
        assert direct is not None
        d = direct["metadata"]["uuid"].lower()
        indirect = []
        for _, other in sorted(self.objectives(), key=lambda o: o[1]["metadata"]["uuid"].lower()):
            o = other["metadata"]["uuid"].lower()
            if o == d:
                continue
            via = sorted(set(signals) & set(self.effective_signals(other)))
            if not via:
                continue
            owns = any(self.library[s].owner == o for s in signals)
            indirect.append({"objective": o, "reason": "owns" if owns else "shares", "via": via})
        return {"direct": d, "scope": scope, "signals": signals, "indirect": indirect}

    def rules(self) -> list[dict[str, Any]]:
        return [doc for _, doc in self.docs if self.family(doc) == "rule"]

    def implements(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {uuid: [] for uuid in sorted(self.library)}
        for rule in self.rules():
            cover = self.coverage(rule)
            for uuid in cover["signals"] if cover else []:
                out[uuid].append(rule["metadata"]["uuid"].lower())
        return {k: sorted(v) for k, v in out.items()}

    def relations(self, doc: dict[str, Any]) -> list[str]:
        if self.family(doc) == "rule":
            model = doc.get("detection_model")
            return [model.lower()] if model else []
        own = doc["metadata"]["uuid"].lower()
        values = {t.lower() for t in doc["objective"].get("threats") or []}
        for entry in doc["objective"]["signals"]:
            target = self.library.get(str(entry.get("reuse", "")).lower())
            if "reuse" in entry and target is not None and target.owner != own:
                values.add(target.owner)
        return sorted(values)


def _section(text: str, heading: str) -> str:
    match = re.search(rf"^(#+) {re.escape(heading)}\n(.*?)(?=^#{{1,3}} |\Z)", text, re.M | re.S)
    if not match:
        raise AssertionError(f"no section {heading!r}")
    return match.group(2)


def _table_codes(section: str) -> list[str]:
    return re.findall(r"^\| `([a-z0-9_]+)` \|", section, re.M)


class SignalReuseWorkspaces(unittest.TestCase):
    expected = json.loads((FIXTURES / "expected.json").read_text())

    def test_valid_workspace(self) -> None:
        ws = Workspace(FIXTURES / "valid")
        exp = self.expected["valid"]
        self.assertEqual(ws.diagnostics, exp["diagnostics"])
        self.assertEqual(
            {doc["metadata"]["uuid"]: ws.effective_signals(doc) for _, doc in ws.objectives()},
            exp["effective_signals"],
        )
        self.assertEqual({r["metadata"]["uuid"]: ws.coverage(r) for r in ws.rules()}, exp["coverage"])
        self.assertEqual(ws.implements(), exp["implements"])
        self.assertEqual({doc["metadata"]["uuid"]: ws.relations(doc) for _, doc in ws.docs}, exp["misp_relations"])

    def test_invalid_workspace(self) -> None:
        ws = Workspace(FIXTURES / "invalid")
        self.assertEqual(ws.diagnostics, self.expected["invalid"]["diagnostics"])

    def test_every_code_reached_or_single_file(self) -> None:
        reached = {d["code"] for d in self.expected["invalid"]["diagnostics"]}
        single_file = {"binding_requires_1_1", "signal_entry_mixed", "invalid_uuid"}
        self.assertEqual(reached | single_file, set(ALL_CODES))

    def test_fixtures_are_shape_valid(self) -> None:
        vocabs = load_vocabularies(ROOT / "vocabularies")
        for path in sorted(FIXTURES.rglob("*.yaml")):
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertEqual([i.code for i in validate_fixture_file(path, vocabs)], [])

    def test_binding_on_1_0_and_mixed_take_precedence(self) -> None:
        cases = [
            ("objective::1.0", {"reuse": "00000000-0000-4000-8099-000000000299"}, "binding_requires_1_1"),
            ("objective::1.1", {"reuse": "00000000-0000-4000-8099-000000000299", "name": "x"}, "signal_entry_mixed"),
        ]
        for schema, entry, code in cases:
            with self.subTest(code=code):
                ws = Workspace.__new__(Workspace)
                ws.root, ws.docs, ws.library, ws.diagnostics = FIXTURES, [], {}, []
                doc = {"metadata": {"uuid": "00000000-0000-4000-8002-000000000299", "schema": schema, "tlp": "green"},
                       "objective": {"signals": [entry]}}
                ws._check("x.yaml", doc)
                self.assertEqual([d["code"] for d in ws.diagnostics], [code])


class RfcAndSpecsAgree(unittest.TestCase):
    rfc = RFC.read_text()
    spec = SPEC.read_text()
    validation = VALIDATION.read_text()

    def test_accepted(self) -> None:
        self.assertIn("- **Status:** accepted", self.rfc)
        self.assertRegex(self.spec, r"(?m)^status: normative$")
        specs_md = (ROOT / "SPECS.md").read_text()
        self.assertRegex(specs_md, r"\| `objective::1\.1` \| normative \|")
        self.assertRegex((ROOT / "rfcs" / "README.md").read_text(), r"\[0011\].*\| accepted \|")

    def test_rfc_code_table(self) -> None:
        self.assertEqual(_table_codes(_section(self.rfc, "Validation codes")), ALL_CODES)

    def test_validation_spec_table(self) -> None:
        self.assertEqual(_table_codes(_section(self.validation, "Signal bindings")), ALL_CODES)

    def test_objective_spec_names_every_code(self) -> None:
        requirements = _section(self.spec, "Requirements")
        for code in ALL_CODES:
            self.assertIn(f"`{code}`", requirements, code)
        for code in RETIRED:
            self.assertNotIn(code, requirements, code)

    def test_no_draft_left(self) -> None:
        for path in (SPEC, SPEC_1_0, ROOT / "specs" / "objects" / "rule-1.0.md",
                     ROOT / "specs" / "objects" / "rule-1.1.md", ROOT / "site" / "index.md", ROOT / "llms.txt"):
            text = path.read_text()
            with self.subTest(path=path.name):
                self.assertNotRegex(text, r"objective-1\.1[^\n]*\bdraft\b|1\.1`?\)? \(draft|objective::1\.1, draft")


if __name__ == "__main__":
    unittest.main()
