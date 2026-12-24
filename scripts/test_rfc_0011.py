#!/usr/bin/env python3
"""Consistency tests for RFC 0011 (signal reuse) and specs/objects/objective-1.1.md.

`Workspace` below is a reference reading of the rules of objective::1.1: the
signal library, the binding checks and their precedence, effective signals,
direct and indirect coverage, and the MISP relations of an objective. It reads
objective::2.0 too, whose requirements are the same entries under other names
(scripts/test_objective_2_0.py). It is not the opentide implementation. It must reproduce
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

from object_fixtures import OBJECTIVE_SHAPES, UUID_V4, load_vocabularies, validate_fixture_file

ROOT = Path(__file__).resolve().parents[1]
RFC = ROOT / "rfcs" / "0011-signal-reuse.md"
SPEC = ROOT / "specs" / "objects" / "objective-1.1.md"
SPEC_1_0 = ROOT / "specs" / "objects" / "objective-1.0.md"
VALIDATION = ROOT / "specs" / "validation.md"
FIXTURES = ROOT / "fixtures" / "cross-object" / "signal-reuse"

TLP_ORDER = ["clear", "green", "amber", "amber+strict", "red"]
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
# The codes objective::2.0 gives the same faults (specs/validation.md, "Requirement bindings").
CODES_2_0 = {
    "signal_entry_mixed": "requirement_entry_mixed",
    "self_signal": "self_requirement",
    "duplicate_signal": "duplicate_requirement",
    "signal_tlp": "requirement_tlp",
}
RETIRED = ["unresolved_signal", "duplicate_signal_uuid"]


FAMILY_ORDER = ["threat", "objective", "rule"]


@dataclass
class Definition:
    uuid: str
    owner: str
    tlp: str


def shape_of(doc: dict[str, Any]) -> Any:
    return OBJECTIVE_SHAPES[doc["metadata"]["schema"]]


def entries_of(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return doc["objective"][shape_of(doc).entries]


def is_mixed(doc: dict[str, Any], entry: dict[str, Any]) -> bool:
    return bool(set(shape_of(doc).fields) & set(entry))


def is_v4(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_V4.fullmatch(value))


@dataclass
class Workspace:
    """Objects of one fixture workspace, read in index order.

    Index order (RFC 0011, "Library and import"): families in the order
    threat, objective, rule; inside a family, paths in byte order; inside a
    file, `metadata.uuid` and then each signal definition in list order.
    """

    root: Path
    docs: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    library: dict[str, Definition] = field(default_factory=dict)
    first: dict[str, str] = field(default_factory=dict)  # uuid -> "object" | "signal"
    diagnostics: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        loaded = []
        for path in self.root.rglob("*.yaml"):
            doc = yaml.safe_load(path.read_text())
            loaded.append((path.relative_to(self.root).as_posix(), doc))
        loaded.sort(key=lambda d: (FAMILY_ORDER.index(self.family(d[1])), d[0].encode()))
        self.docs = loaded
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

    @staticmethod
    def definitions(doc: dict[str, Any]) -> list[tuple[int, dict[str, Any]]]:
        return [(i, e) for i, e in enumerate(entries_of(doc)) if "reuse" not in e and "uuid" in e]

    def _index(self) -> None:
        def row(rel: str, path: str, uuid: str, kind: str) -> bool:
            key = uuid.lower()
            if key in self.first:
                self.diagnostics.append({"file": rel, "path": path, "code": "duplicate_id"})
                return False
            self.first[key] = kind
            return True

        for rel, doc in self.docs:
            own = doc["metadata"]["uuid"].lower()
            row(rel, "metadata.uuid", own, "object")
            if self.family(doc) != "objective":
                continue
            for i, entry in self.definitions(doc):
                if row(rel, f"{shape_of(doc).path}[{i}].uuid", entry["uuid"], "signal"):
                    self.library[entry["uuid"].lower()] = Definition(entry["uuid"].lower(), own, doc["metadata"]["tlp"])

    def _check(self, rel: str, doc: dict[str, Any]) -> None:
        schema = doc["metadata"]["schema"]
        tlp = doc["metadata"]["tlp"]
        own_definitions = {e["uuid"].lower() for _, e in self.definitions(doc)}
        bound: set[str] = set()

        def report(path: str, code: str) -> None:
            code = CODES_2_0.get(code, code) if schema == "objective::2.0" else code
            self.diagnostics.append({"file": rel, "path": path, "code": code})

        for i, entry in enumerate(entries_of(doc)):
            at = f"{shape_of(doc).path}[{i}]"
            if "reuse" not in entry:
                # A definition's codes are independent of each other.
                if schema == "objective::1.0":
                    continue
                if not is_v4(entry.get("uuid")):
                    report(f"{at}.uuid", "invalid_uuid")
                parent = entry.get("parent")
                if parent and str(parent).lower() not in self.library:
                    report(f"{at}.parent", "invalid_ref")
                continue
            # A binding gets at most one code, in BINDING_CODES order.
            if schema == "objective::1.0":
                report(f"{at}.reuse", "binding_requires_1_1")
                continue
            if is_mixed(doc, entry):
                report(at, "signal_entry_mixed")
                continue
            if set(entry) - {"reuse"}:
                report(at, "unknown_key")  # the model's error, in signal_entry_mixed's place
                continue
            if not is_v4(entry["reuse"]):
                report(f"{at}.reuse", "invalid_uuid")
                continue
            target = self.library.get(entry["reuse"].lower())
            if target is None:
                report(f"{at}.reuse", "invalid_ref")
                continue
            if target.uuid in own_definitions:
                report(f"{at}.reuse", "self_signal")
                continue
            if target.uuid in bound:
                report(f"{at}.reuse", "duplicate_signal")
                continue
            bound.add(target.uuid)
            if tlp in TLP_ORDER and target.tlp in TLP_ORDER and TLP_ORDER.index(tlp) < TLP_ORDER.index(target.tlp):
                report(f"{at}.reuse", "signal_tlp")

    def effective_entries(self, doc: dict[str, Any]) -> list[str]:
        out: list[str] = []
        binds = doc["metadata"]["schema"] != "objective::1.0"
        own = doc["metadata"]["uuid"].lower()
        for entry in entries_of(doc):
            if "reuse" in entry:
                if not binds or is_mixed(doc, entry):
                    continue
                uuid = str(entry["reuse"]).lower()
            else:
                uuid = str(entry.get("uuid")).lower()
                # Only the library definition counts; a later duplicate adds nothing.
                if uuid in self.library and self.library[uuid].owner != own:
                    continue
            if uuid in self.library and uuid not in out:
                out.append(uuid)
        return out

    def resolve(self, uuid: str) -> tuple[str, dict[str, Any]] | None:
        """A detection_model: its first occurrence in index order."""
        kind = self.first.get(uuid)
        if kind == "signal":
            owner = self.objective(self.library[uuid].owner)
            return ("signal", owner) if owner else None
        doc = self.objective(uuid) if kind == "object" else None
        return ("objective", doc) if doc else None

    def coverage(self, rule: dict[str, Any]) -> dict[str, Any] | None:
        model = str(rule.get("detection_model") or "").lower()
        found = self.resolve(model)
        if found is None:
            return None
        kind, direct = found
        scope, signals = (model, [model]) if kind == "signal" else (None, self.effective_entries(direct))
        d = direct["metadata"]["uuid"].lower()
        threats = lambda doc: sorted(t.lower() for t in doc["objective"].get("threats") or [])
        indirect = []
        for _, other in sorted(self.objectives(), key=lambda o: o[1]["metadata"]["uuid"].lower()):
            o = other["metadata"]["uuid"].lower()
            if o == d:
                continue
            via = sorted(set(signals) & set(self.effective_entries(other)))
            if not via:
                continue
            owns = any(self.library[s].owner == o for s in signals)
            indirect.append({"objective": o, "reason": "owns" if owns else "shares", "via": via, "threats": threats(other)})
        return {"direct": d, "scope": scope, "signals": signals, "direct_threats": threats(direct), "indirect": indirect}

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
        """MISP `opentide-relation` values (specs/sharing/misp-1.0.md)."""
        family = self.family(doc)
        if family == "rule":
            model = doc.get("detection_model")
            return [model.lower()] if model else []
        if family != "objective":
            return []
        own = doc["metadata"]["uuid"].lower()
        values = {t.lower() for t in doc["objective"].get("threats") or []}
        if doc["metadata"]["schema"] != "objective::1.0":
            for entry in entries_of(doc):
                if "reuse" not in entry or is_mixed(doc, entry):
                    continue
                target = self.library.get(str(entry["reuse"]).lower())
                if target is not None and target.owner != own:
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

    @staticmethod
    def by_uuid(ws: Workspace, docs: list[tuple[str, dict[str, Any]]], fn: Any) -> dict[str, Any]:
        return {doc["metadata"]["uuid"].lower(): fn(doc) for _, doc in docs}

    def test_valid_workspace(self) -> None:
        ws = Workspace(FIXTURES / "valid")
        exp = self.expected["valid"]
        self.assertEqual(ws.diagnostics, exp["diagnostics"])
        self.assertEqual(self.by_uuid(ws, ws.objectives(), ws.effective_entries), exp["effective_signals"])
        self.assertEqual({r["metadata"]["uuid"]: ws.coverage(r) for r in ws.rules()}, exp["coverage"])
        self.assertEqual(ws.implements(), exp["implements"])
        self.assertEqual(self.by_uuid(ws, ws.docs, ws.relations), exp["misp_relations"])

    def test_invalid_workspace(self) -> None:
        ws = Workspace(FIXTURES / "invalid")
        exp = self.expected["invalid"]
        self.assertEqual(ws.diagnostics, exp["diagnostics"])
        self.assertEqual(self.by_uuid(ws, ws.objectives(), ws.effective_entries), exp["effective_signals"])
        self.assertEqual(self.by_uuid(ws, ws.docs, ws.relations), exp["misp_relations"])

    def test_every_code_reached_or_single_file(self) -> None:
        reached = {d["code"] for d in self.expected["invalid"]["diagnostics"]}
        single_file = {"binding_requires_1_1", "signal_entry_mixed", "invalid_uuid"}
        self.assertEqual(reached | single_file, set(ALL_CODES))

    def test_fixtures_are_shape_valid(self) -> None:
        vocabs = load_vocabularies(ROOT / "vocabularies")
        for path in sorted(FIXTURES.rglob("*.yaml")):
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertEqual([i.code for i in validate_fixture_file(path, vocabs)], [])


OWNER = "00000000-0000-4000-8002-000000000901"
GREEN = "00000000-0000-4000-8099-000000000901"
AMBER = "00000000-0000-4000-8099-000000000902"


def _probe(schema: str, tlp: str, entries: list[dict[str, Any]]) -> list[str]:
    """The codes the reference reading gives `entries` on one consumer, beside one owner."""
    ws = Workspace.__new__(Workspace)
    ws.root, ws.docs, ws.diagnostics, ws.first = FIXTURES, [], [], {}
    ws.library = {GREEN: Definition(GREEN, OWNER, "green"), AMBER: Definition(AMBER, OWNER, "amber")}
    doc = {"metadata": {"uuid": "00000000-0000-4000-8002-000000000902", "schema": schema, "tlp": tlp},
           "objective": {"signals": entries}}
    ws._check("x.yaml", doc)
    return [d["code"] for d in ws.diagnostics]


class Precedence(unittest.TestCase):
    """Each adjacent pair of BINDING_CODES: the earlier code wins on one entry."""

    def test_pairs(self) -> None:
        cases = [
            ("binding_requires_1_1 > signal_entry_mixed", "objective::1.0", "green", [{"reuse": "x", "name": "n"}], ["binding_requires_1_1"]),
            ("signal_entry_mixed > invalid_uuid", "objective::1.1", "green", [{"reuse": "x", "name": "n"}], ["signal_entry_mixed"]),
            ("invalid_uuid > invalid_ref", "objective::1.1", "green", [{"reuse": "not-a-uuid"}], ["invalid_uuid"]),
            ("invalid_ref > self_signal", "objective::1.1", "green",
             [{"uuid": "00000000-0000-4000-8099-000000000999", "name": "d"}, {"reuse": "00000000-0000-4000-8099-000000000999"}], ["invalid_ref"]),
            ("self_signal > duplicate_signal", "objective::1.1", "amber",
             [{"uuid": GREEN, "name": "d"}, {"reuse": GREEN}, {"reuse": GREEN}], ["self_signal", "self_signal"]),
            ("duplicate_signal > signal_tlp", "objective::1.1", "clear", [{"reuse": GREEN}, {"reuse": GREEN.upper()}], ["signal_tlp", "duplicate_signal"]),
            ("signal_entry_mixed > unknown key", "objective::1.1", "green", [{"reuse": "x", "name": "n", "note": "n"}], ["signal_entry_mixed"]),
            ("unknown key > invalid_uuid", "objective::1.1", "green", [{"reuse": "not-a-uuid", "note": "n"}], ["unknown_key"]),
            ("an unresolved binding is not an earlier binding", "objective::1.1", "green",
             [{"reuse": "00000000-0000-4000-8099-000000000999"}, {"reuse": "00000000-0000-4000-8099-000000000999"}],
             ["invalid_ref", "invalid_ref"]),
            ("amber+strict binds amber", "objective::1.1", "amber+strict", [{"reuse": AMBER}], []),
            ("amber binds amber", "objective::1.1", "amber", [{"reuse": AMBER}], []),
            ("green binds amber", "objective::1.1", "green", [{"reuse": AMBER}], ["signal_tlp"]),
            ("1.1 definition with a non-v4 uuid", "objective::1.1", "green",
             [{"uuid": "00000000-0000-1000-8099-000000000001", "name": "d", "parent": "00000000-0000-4000-8099-000000000998"}],
             ["invalid_uuid", "invalid_ref"]),
            ("1.0 definition is not checked", "objective::1.0", "green",
             [{"uuid": "00000000-0000-1000-8099-000000000001", "name": "d", "parent": "00000000-0000-4000-8099-000000000998"}], []),
        ]
        for name, schema, tlp, entries, codes in cases:
            with self.subTest(name):
                self.assertEqual(_probe(schema, tlp, entries), codes)

    def test_fixture_checker_stops_at_the_first_code(self) -> None:
        import tempfile

        vocabs = load_vocabularies(ROOT / "vocabularies")
        base = yaml.safe_load((ROOT / "fixtures" / "invalid" / "objective-1.0-signal-binding.yaml").read_text())
        for schema, entry, code in [
            ("objective::1.0", {"reuse": "not-a-uuid", "name": "x"}, "binding_requires_1_1"),
            ("objective::1.1", {"reuse": "not-a-uuid", "name": "x"}, "signal_entry_mixed"),
            ("objective::1.1", {"reuse": "not-a-uuid", "note": "x"}, "unknown_key"),
            ("objective::1.1", {"note": "x"}, "signal_entry_mixed"),
            ("objective::1.1", {"reuse": "not-a-uuid"}, "invalid_uuid"),
        ]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as tmp:
                doc = dict(base, metadata=dict(base["metadata"], schema=schema))
                doc["objective"] = dict(base["objective"], signals=[entry])
                path = Path(tmp) / "probe.yaml"
                path.write_text(yaml.safe_dump(doc))
                codes = [i.code for i in validate_fixture_file(path, vocabs) if i.path.startswith("objective.signals")]
                self.assertEqual(codes, [code])

    def test_fixture_checker_skips_1_0_definition_uuids(self) -> None:
        import tempfile

        vocabs = load_vocabularies(ROOT / "vocabularies")
        doc = yaml.safe_load((ROOT / "fixtures" / "valid" / "objective-1.0.yaml").read_text())
        for schema, codes in [("objective::1.0", []), ("objective::1.1", ["invalid_uuid"])]:
            with self.subTest(schema=schema), tempfile.TemporaryDirectory() as tmp:
                probe = dict(doc, metadata=dict(doc["metadata"], schema=schema))
                signal = dict(doc["objective"]["signals"][0], uuid="00000000-0000-1000-8099-000000000001")
                probe["objective"] = dict(doc["objective"], signals=[signal])
                path = Path(tmp) / "probe.yaml"
                path.write_text(yaml.safe_dump(probe))
                found = [i.code for i in validate_fixture_file(path, vocabs) if i.path.startswith("objective.signals")]
                self.assertEqual(found, codes)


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
