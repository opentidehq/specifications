#!/usr/bin/env python3
"""specs/platforms/splunk-macros-1.0.md (normative): the `[[macros]]` of `platforms/splunk.toml`, their
fixtures, a reference reading of macro resolution and expansion, the request goldens, the state
file, the snapshot, the drift kind's parity fixtures, and RFC 0033.

The checker and the resolver below are reference readings of the spec, not opentide's code.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs" / "platforms" / "splunk-macros-1.0.md"
RFC = ROOT / "rfcs" / "0033-splunk-search-macros.md"
FIXTURES = ROOT / "fixtures" / "platforms" / "splunk-macros"
GOLDEN = ROOT / "fixtures" / "platforms" / "splunk"
STATE = ROOT / "fixtures" / "deployment" / "splunk-macros"
STATE_SCHEMA = ROOT / "schemas" / "splunk.macros.state.1.0.schema.json"
DRIFT = ROOT / "fixtures" / "drift" / "splunk_search_macro"
SECTIONS = ["Summary", "Requirements", "Definition", "Relationships", "Defaults & overrides", "Examples", "History"]
STATE_INVALID = {
    "tenant-mismatch.json", "unsorted.json", "duplicate-key.json", "owner-admin.json", "sharing-user.json",
    "name-with-arity.json", "empty.json",
}
INVALID = {
    "splunk-macros-unknown-key.toml": "splunk_macro_config",
    "splunk-macros-tenants-missing.toml": "splunk_macro_config",
    "splunk-macros-definition-blank.toml": "splunk_macro_config",
    "splunk-macros-sharing-private.toml": "splunk_macro_config",
    "splunk-macros-errormsg-alone.toml": "splunk_macro_config",
    "splunk-macros-unknown-tenant.toml": "splunk_macro_tenant",
    "splunk-macros-name-arity.toml": "splunk_macro_name",
    "splunk-macros-args-duplicate.toml": "splunk_macro_args",
    "splunk-macros-args-name.toml": "splunk_macro_args",
    "splunk-macros-duplicate.toml": "splunk_macro_duplicate",
    "splunk-macros-global-twice.toml": "splunk_macro_duplicate",
    "splunk-macros-cycle.toml": "splunk_macro_cycle",
}
KEYS = {"name", "args", "definition", "iseval", "validation", "errormsg", "description", "app", "sharing", "tenants", "enabled"}
NAME = re.compile(r"^[A-Za-z0-9_-]+$")
ARG = re.compile(r"^[A-Za-z0-9_-]+$")
SHARING = {"app", "global"}
DEPTH = 16
# Every code splunk-macros-1.0 defines; the spec's Diagnostics and the RFC's validation table hold each.
CODES = {
    "splunk_macro_config", "splunk_macro_tenant", "splunk_macro_name", "splunk_macro_args", "splunk_macro_duplicate",
    "splunk_macro_cycle", "splunk_macro_definition", "splunk_macro_call", "splunk_macro_unknown", "splunk_macro_arity",
    "splunk_macro_not_deployed", "splunk_macro_not_visible", "splunk_macro_depth", "splunk_macro_expansion",
    "splunk_macro_name_taken", "splunk_macro_unconfirmed", "splunk_macro_failed", "splunk_macro_changed",
    "splunk_macro_overwritten", "splunk_macro_recreated", "splunk_macro_retirable", "splunk_macro_retire_skipped",
    "splunk_macro_unverified", "splunk_macro_in_use", "splunk_macro_managed", "splunk_snapshot_drift",
    "splunk_macro_adopted", "splunk_macro_lookup_failed",
}
CODE = re.compile(r"`(splunk_macro_[a-z_]+|splunk_snapshot_drift)`")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _json(path: Path) -> Any:
    return json.loads(_read(path))


def tenant_apps() -> dict[str, str]:
    doc = tomllib.loads(_read(FIXTURES / "tenant.toml"))
    return {t["name"]: t["setup"]["app"] for t in doc["tenants"]}


TENANTS = tenant_apps()


# --- configuration load ------------------------------------------------------------------------


def _shape(entry: Any) -> bool:
    if not isinstance(entry, dict) or not set(entry) <= KEYS:
        return False
    tenants = entry.get("tenants")
    args = entry.get("args", [])
    definition = entry.get("definition")
    validation = entry.get("validation", "")
    errormsg = entry.get("errormsg", "")
    app = entry.get("app", "x")
    return (
        isinstance(entry.get("name"), str)
        and isinstance(definition, str) and bool(definition.strip())
        and isinstance(args, list) and all(isinstance(a, str) for a in args)
        and isinstance(entry.get("iseval", False), bool)
        and isinstance(validation, str) and isinstance(errormsg, str)
        and (not errormsg or bool(validation.strip()))
        and isinstance(entry.get("description", ""), str)
        and isinstance(app, str) and bool(app.strip())
        and entry.get("sharing", "app") in SHARING
        and isinstance(tenants, list) and bool(tenants) and all(isinstance(t, str) for t in tenants)
        and isinstance(entry.get("enabled", True), bool)
    )


def entries_on(doc: dict[str, Any], tenant: str) -> list[dict[str, Any]]:
    """The enabled entries of the file on a tenant, each with its resolved `app` and `arity`."""
    out = []
    for entry in doc.get("macros", []):
        if entry.get("enabled", True) and tenant in entry["tenants"]:
            out.append({
                **entry,
                "app": entry.get("app", TENANTS.get(tenant, "")),
                "arity": len(entry.get("args", [])),
                "sharing": entry.get("sharing", "app"),
                "iseval": entry.get("iseval", False),
                "args": entry.get("args", []),
            })
    return out


def check(doc: Any) -> set[str]:
    """The configuration-load codes of splunk-macros-1.0 that need no SPL parser and no tenant."""
    if not isinstance(doc, dict) or not set(doc) <= {"macros"} or not isinstance(doc.get("macros", []), list):
        return {"splunk_macro_config"}
    codes: set[str] = set()
    for entry in doc.get("macros", []):
        if not _shape(entry):
            codes.add("splunk_macro_config")
            continue
        if not NAME.match(entry["name"]):
            codes.add("splunk_macro_name")
        args = entry.get("args", [])
        if len(set(args)) != len(args) or not all(ARG.match(a) for a in args):
            codes.add("splunk_macro_args")
        if any(t not in TENANTS for t in entry["tenants"]):
            codes.add("splunk_macro_tenant")
    if codes & {"splunk_macro_config", "splunk_macro_tenant"}:
        return codes
    for tenant in TENANTS:
        on = entries_on(doc, tenant)
        identities = [(e["name"], e["arity"], e["app"]) for e in on]
        globals_ = [(e["name"], e["arity"]) for e in on if e["sharing"] == "global"]
        if len(identities) != len(set(identities)) or len(globals_) != len(set(globals_)):
            codes.add("splunk_macro_duplicate")
    if not codes and _has_cycle(doc):
        codes.add("splunk_macro_cycle")
    return codes


def _file_lookup(on: list[dict[str, Any]], name: str, arity: int, app: str) -> dict[str, Any] | None:
    for e in on:
        if (e["name"], e["arity"], e["app"]) == (name, arity, app):
            return e
    for e in on:
        if (e["name"], e["arity"]) == (name, arity) and e["sharing"] == "global":
            return e
    return None


def _has_cycle(doc: dict[str, Any]) -> bool:
    """Whether, on some tenant, file entries call each other in a cycle; calls in an entry resolve in its own app."""
    for tenant in TENANTS:
        on = entries_on(doc, tenant)
        edges: dict[int, set[int]] = {}
        for i, e in enumerate(on):
            calls, _ = scan(e["definition"])
            for call in calls:
                if call is None:
                    continue
                target = _file_lookup(on, call[0], len(call[1]), e["app"])
                if target is not None:
                    edges.setdefault(i, set()).add(next(j for j, x in enumerate(on) if x is target))
        state: dict[int, int] = {}

        def visit(node: int) -> bool:
            state[node] = 1
            for nxt in edges.get(node, ()):
                if state.get(nxt) == 1 or (state.get(nxt) is None and visit(nxt)):
                    return True
            state[node] = 2
            return False

        if any(state.get(n) is None and visit(n) for n in list(edges)):
            return True
    return False


# --- calls, resolution and expansion -----------------------------------------------------------

CALL = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*(?:\((.*)\))?\s*$", re.S)


def split_args(text: str) -> list[str] | None:
    """Arguments split at top-level commas; double quotes and nested parentheses respected; trimmed."""
    out, depth, quote, cur, i = [], 0, False, [], 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            cur.append(text[i : i + 2])
            i += 2
            continue
        if c == '"':
            quote = not quote
        elif not quote and c == "(":
            depth += 1
        elif not quote and c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif not quote and depth == 0 and c == ",":
            out.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    if depth or quote:
        return None
    out.append("".join(cur).strip())
    return out if all(out) else None


def scan(text: str) -> tuple[list[tuple[str, list[str], int, int] | None], bool]:
    """The backtick calls of a search, outside double-quoted values, as (name, args, start, end); None for a
    malformed one. A backslash escapes the next character. The flag says whether a backtick was unterminated."""
    calls: list[tuple[str, list[str], int, int] | None] = []
    i, quote = 0, False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            quote = not quote
        elif c == "`" and not quote:
            j, inner_quote = i + 1, False
            while j < len(text):
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    inner_quote = not inner_quote
                elif text[j] == "`" and not inner_quote:
                    break
                j += 1
            if j >= len(text):
                calls.append(None)
                return calls, True
            match = CALL.match(text[i + 1 : j])
            if not match:
                calls.append(None)
            else:
                args = [] if match.group(2) is None else split_args(match.group(2))
                calls.append(None if args is None else (match.group(1), args, i, j + 1))
            i = j + 1
            continue
        i += 1
    return calls, False


def _snapshot_lookup(snapshot: list[dict[str, Any]], name: str, arity: int, app: str) -> dict[str, Any] | None:
    live = [m for m in snapshot if not m["disabled"] and m["sharing"] in SHARING and (m["name"], len(m["args"])) == (name, arity)]
    for m in live:
        if m["app"] == app:
            return m
    for m in sorted((m for m in live if m["sharing"] == "global"), key=lambda m: m["app"]):
        return m
    return None


def resolve(doc: dict[str, Any], tenant: str, snapshot: list[dict[str, Any]] | None, catalogue: dict[str, list[int]],
            name: str, arity: int) -> tuple[str, Any] | tuple[str, str, str]:
    """("file", entry) | ("snapshot", macro) | ("catalogue", None) | ("code", code, level)."""
    app = TENANTS[tenant]
    on = entries_on(doc, tenant)
    found = _file_lookup(on, name, arity, app)
    if found is not None:
        return ("file", found)
    if snapshot is not None:
        found = _snapshot_lookup(snapshot, name, arity, app)
        if found is not None:
            return ("snapshot", found)
    elif arity in catalogue.get(name, []):
        return ("catalogue", None)
    hidden = [e for e in on if (e["name"], e["arity"]) == (name, arity)]
    hidden += [m for m in snapshot or [] if (m["name"], len(m["args"])) == (name, arity) and m["sharing"] == "app" and not m["disabled"]]
    if hidden:
        return ("code", "splunk_macro_not_visible", "error")
    elsewhere = [e for t in TENANTS if t != tenant for e in entries_on(doc, t) if (e["name"], e["arity"]) == (name, arity)]
    if elsewhere:
        return ("code", "splunk_macro_not_deployed", "error")
    other = {e["arity"] for e in on if e["name"] == name and (e["app"] == app or e["sharing"] == "global")}
    other |= {len(m["args"]) for m in snapshot or [] if m["name"] == name and (m["app"] == app or m["sharing"] == "global")}
    if other:
        return ("code", "splunk_macro_arity", "error")
    if snapshot is None and catalogue.get(name):
        return ("code", "splunk_macro_arity", "warning")
    return ("code", "splunk_macro_unknown", "error" if snapshot is not None else "warning")


def expand(doc: dict[str, Any], tenant: str, snapshot: list[dict[str, Any]] | None, catalogue: dict[str, list[int]],
           search: str) -> tuple[list[tuple[str, str]], str | None]:
    """The codes a rule's search raises on a tenant, and its expansion (None when it has a code, or when a
    call resolved only through the bundled catalogue, which has no definition)."""
    codes: list[tuple[str, str]] = []
    opaque = False

    def walk(text: str, stack: tuple[tuple[str, int, str], ...]) -> str:
        nonlocal opaque
        calls, _ = scan(text)
        out, last = [], 0
        for call in calls:
            if call is None:
                codes.append(("splunk_macro_call", "error"))
                continue
            name, args, start, end = call
            out.append(text[last:start])
            last = end
            found = resolve(doc, tenant, snapshot, catalogue, name, len(args))
            if found[0] == "code":
                codes.append((found[1], found[2]))
                out.append(text[start:end])
                continue
            if found[0] == "catalogue":
                opaque = True
                out.append(text[start:end])
                continue
            macro = found[1]
            identity = (macro["name"], len(macro["args"]), macro["app"])
            if identity in stack:
                codes.append(("splunk_macro_cycle", "error"))
                continue
            if len(stack) >= DEPTH:
                codes.append(("splunk_macro_depth", "error"))
                continue
            if macro["iseval"]:
                out.append(f'"opentide_iseval_{macro["name"]}"')
                continue
            body = macro["definition"]
            for arg, value in zip(macro["args"], args):
                body = body.replace(f"${arg}$", value)
            out.append(walk(body, (*stack, identity)))
        out.append(text[last:])
        return "".join(out)

    expanded = walk(search, ())
    return codes, None if codes or opaque else expanded


def snapshot_of(tenant: str) -> list[dict[str, Any]] | None:
    path = FIXTURES / "snapshot" / tenant / "macros.json"
    return _json(path)["macros"] if path.is_file() else None


# --- the deploy's unchanged check, for drift ---------------------------------------------------

TRUE = {"1", "t", "T", "true", "True", "TRUE", "yes", "Yes", "YES"}
FALSE = {"0", "f", "F", "false", "False", "FALSE", "no", "No", "NO", ""}


def as_bool(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if value in TRUE:
        return True
    if value in FALSE:
        return False
    return value


def differences(compiled: dict[str, Any], held: Any) -> tuple[str, list[dict[str, Any]]]:
    if held is None:
        return "missing", []
    entry = held["entry"][0]
    content, acl = entry["content"], entry["acl"]
    if acl["app"] != compiled["app"]:
        return "missing", []
    out = []

    def diff(path: str, expected: Any, observed: Any, same: bool) -> None:
        if not same:
            out.append({"path": path, "kind": "changed", "expected": expected, "observed": observed})

    held_args = [a.strip() for a in content.get("args", "").split(",") if a.strip()]
    diff("definition", compiled["definition"], content["definition"], compiled["definition"].rstrip() == content["definition"].rstrip())
    diff("args", compiled["args"], held_args, compiled["args"] == held_args)
    diff("iseval", compiled["iseval"], as_bool(content.get("iseval", "0")), compiled["iseval"] == as_bool(content.get("iseval", "0")))
    for key in ("validation", "errormsg", "description"):
        diff(key, compiled[key], content.get(key, ""), compiled[key] == content.get(key, ""))
    diff("sharing", compiled["sharing"], acl["sharing"], compiled["sharing"] == acl["sharing"])
    diff("disabled", False, as_bool(content.get("disabled", False)), as_bool(content.get("disabled", False)) is False)
    return ("drifted" if out else "in_sync"), out


# --- tests -------------------------------------------------------------------------------------


def _toml(name: str) -> dict[str, Any]:
    return tomllib.loads(_read(FIXTURES / "valid" / name))


def _golden(name: str) -> Any:
    return _json(GOLDEN / name)


def stanza(entry: dict[str, Any]) -> str:
    args = entry.get("args", [])
    return f"{entry['name']}({len(args)})" if args else entry["name"]


def create_body(entry: dict[str, Any]) -> dict[str, str]:
    body = {"name": stanza(entry), "definition": entry["definition"]}
    if entry.get("args"):
        body["args"] = ",".join(entry["args"])
    body["iseval"] = "1" if entry.get("iseval", False) else "0"
    for key in ("validation", "errormsg", "description"):
        if entry.get(key):
            body[key] = entry[key]
    return body


def update_body(entry: dict[str, Any]) -> dict[str, str]:
    return {
        "definition": entry["definition"],
        "args": ",".join(entry.get("args", [])),
        "iseval": "1" if entry.get("iseval", False) else "0",
        "validation": entry.get("validation", ""),
        "errormsg": entry.get("errormsg", ""),
        "description": entry.get("description", ""),
    }


class SpecTests(unittest.TestCase):
    def test_frontmatter_and_sections(self) -> None:
        text = _read(SPEC)
        for line in ("spec: splunk-macros", 'version: "1.1"', "schema_id: splunk.macros::1.0", "status: normative", "supersedes: null"):
            self.assertIn(line, text)
        self.assertEqual(re.findall(r"^## (.+)$", text, flags=re.MULTILINE), SECTIONS)

    def test_constraint_table_matches_the_fixtures(self) -> None:
        section = _read(SPEC).split("### Constraints", 1)[1].split("### ", 1)[0]
        codes = set(re.findall(r"^\| `([a-z_]+)` \|", section, flags=re.MULTILINE))
        self.assertEqual(set(INVALID.values()) | {"splunk_macro_definition"}, codes)

    def test_every_code_is_in_the_diagnostics(self) -> None:
        text = _read(SPEC)
        self.assertEqual(set(CODE.findall(text)), CODES)
        diagnostics = text.split("### Diagnostics", 1)[1].split("## Relationships", 1)[0]
        for code in sorted(CODES):
            self.assertIn(f"| `{code}` |", diagnostics, code)

    def test_listed(self) -> None:
        self.assertIn("[specs/platforms/splunk-macros-1.0.md](specs/platforms/splunk-macros-1.0.md)", _read(ROOT / "SPECS.md"))
        self.assertIn("[0033](0033-splunk-search-macros.md)", _read(ROOT / "rfcs" / "README.md"))
        self.assertIn("splunk-macros-1.0.md", _read(ROOT / "specs" / "platforms" / "splunk-1.0.md"))
        self.assertIn("specs/platforms/splunk-macros-1.0.md", _read(ROOT / "llms.txt"))

    def test_example_is_the_complete_fixture(self) -> None:
        (block,) = re.findall(r"```toml\n(.*?)```", _read(SPEC).split("## Examples", 1)[1], flags=re.S)
        self.assertEqual(tomllib.loads(block), _toml("splunk-macros.toml"))

    def test_amended_specs_name_the_new_files(self) -> None:
        specs = ROOT / "specs"
        self.assertIn(".opentide/states/splunk-macros/<tenant>.json", _read(specs / "deployment-state.md"))
        self.assertIn("splunk.macros.state::1.0", _read(specs / "deployment-state.md"))
        self.assertIn(".opentide/states/splunk-macros/", _read(specs / "workspace.md"))
        self.assertIn(".opentide/catalogs/splunk/<tenant>/", _read(specs / "workspace.md"))
        self.assertIn(".opentide/states/splunk-macros/", _read(specs / "validation.md"))
        self.assertIn("splunk_search_macro", _read(specs / "drift.md"))
        self.assertIn("Splunk search macros", _read(specs / "deployment.md"))
        self.assertIn("`[[macros]]`", _read(specs / "configuration.md"))


class FixtureTests(unittest.TestCase):
    def test_valid(self) -> None:
        for path in sorted((FIXTURES / "valid").glob("*.toml")):
            with self.subTest(name=path.name):
                self.assertEqual(check(tomllib.loads(_read(path))), set())

    def test_invalid(self) -> None:
        self.assertEqual(sorted(p.name for p in (FIXTURES / "invalid").glob("*.toml")), sorted(INVALID))
        for name, code in INVALID.items():
            with self.subTest(name=name):
                text = _read(FIXTURES / "invalid" / name)
                self.assertTrue(text.splitlines()[0].startswith(f"# {code}:"))
                self.assertEqual(check(tomllib.loads(text)), {code})

    def test_complete_fixture_has_every_key(self) -> None:
        self.assertEqual(set(_toml("splunk-macros.toml")["macros"][0]), KEYS)

    def test_overloads_are_distinct_identities(self) -> None:
        doc = _toml("splunk-macros-overload.toml")
        on = entries_on(doc, "splunk-prod")
        self.assertEqual(sorted((e["name"], e["arity"], e["app"]) for e in on),
                         [("corp_hosts", 0, "corp_soc"), ("corp_hosts", 0, "search"), ("corp_hosts", 1, "search")])
        doc["macros"][3]["enabled"] = True
        self.assertEqual(check(doc), {"splunk_macro_duplicate"})

    def test_an_entry_takes_each_tenants_app(self) -> None:
        doc = _toml("splunk-macros.toml")
        self.assertEqual({t: [e["app"] for e in entries_on(doc, t) if e["name"] == "corp_windows_process"] for t in TENANTS},
                         {"splunk-prod": ["search"], "splunk-es": ["SplunkEnterpriseSecuritySuite"]})


class ResolutionTests(unittest.TestCase):
    def test_cases(self) -> None:
        cases = _json(FIXTURES / "resolution.json")
        doc = _toml("splunk-macros.toml")
        self.assertTrue(cases["cases"])
        for case in cases["cases"]:
            with self.subTest(case=case["case"]):
                codes, expanded = expand(doc, case["tenant"], snapshot_of(case["tenant"]), cases["catalogue"], case["search"])
                self.assertEqual([list(c) for c in codes], case["codes"])
                self.assertEqual(expanded, case["expanded"])

    def test_cycle_and_depth(self) -> None:
        cycle = tomllib.loads(_read(FIXTURES / "invalid" / "splunk-macros-cycle.toml"))
        codes, expanded = expand(cycle, "splunk-prod", None, {}, "`corp_a`")
        self.assertIn(("splunk_macro_cycle", "error"), codes)
        self.assertIsNone(expanded)
        chain = {"macros": [
            {"name": f"m{i}", "definition": f"`m{i + 1}`" if i < DEPTH else "index=main", "tenants": ["splunk-prod"]}
            for i in range(DEPTH + 1)
        ]}
        self.assertEqual(check(chain), set())
        self.assertEqual(expand(chain, "splunk-prod", None, {}, "`m1`"), ([], "index=main"))
        self.assertEqual(expand(chain, "splunk-prod", None, {}, "`m0`")[0], [("splunk_macro_depth", "error")])

    def test_snapshot_shape(self) -> None:
        for tenant_dir in sorted((FIXTURES / "snapshot").iterdir()):
            with self.subTest(tenant=tenant_dir.name):
                meta = _json(tenant_dir / "meta.json")
                self.assertEqual(set(meta), {"taken", "tenant", "url"})
                self.assertEqual(meta["tenant"], tenant_dir.name)
                text = _read(tenant_dir / "macros.json")
                self.assertEqual(json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n", text)
                macros = json.loads(text)["macros"]
                keys = {"stanza", "name", "args", "definition", "iseval", "validation", "errormsg", "description",
                        "app", "sharing", "owner", "removable", "disabled"}
                for m in macros:
                    self.assertEqual(set(m), keys)
                    self.assertEqual(m["stanza"], stanza(m))
                    self.assertIn(m["sharing"], SHARING)
                self.assertEqual(macros, sorted(macros, key=lambda m: (m["app"], m["stanza"])))


class GoldenTests(unittest.TestCase):
    def setUp(self) -> None:
        doc = _toml("splunk-macros.toml")
        self.args, self.glob = doc["macros"][0], doc["macros"][1]
        self.base = "/servicesNS/nobody/search/configs/conf-macros"

    def test_creates(self) -> None:
        for name, entry in (("splunk-macro-args.create.api.json", self.args), ("splunk-macro-global.create.api.json", self.glob)):
            with self.subTest(golden=name):
                golden = _golden(name)
                self.assertEqual((golden["method"], golden["path"], golden["query"]), ("POST", self.base, {"output_mode": "json"}))
                self.assertEqual(golden["content_type"], "application/x-www-form-urlencoded")
                self.assertEqual(golden["body"], create_body(entry))
                self.assertFalse({"tenants", "app", "sharing", "enabled"} & set(golden["body"]))

    def test_update(self) -> None:
        golden = _golden("splunk-macro-args.update.api.json")
        self.assertEqual((golden["method"], golden["path"]), ("POST", f"{self.base}/corp_process_by_user%282%29"))
        self.assertEqual(golden["body"], update_body(self.args))

    def test_acl_and_delete(self) -> None:
        acl = _golden("splunk-macro-global.acl.api.json")
        self.assertEqual((acl["method"], acl["path"]), ("POST", f"{self.base}/corp_windows_process/acl"))
        self.assertEqual({k: acl["body"][k] for k in ("owner", "sharing")}, {"owner": "nobody", "sharing": self.glob["sharing"]})
        self.assertEqual(set(acl["body"]), {"owner", "sharing", "perms.read", "perms.write"})
        delete = _golden("splunk-macro-global.delete.api.json")
        self.assertEqual((delete["method"], delete["path"], delete["body"]), ("DELETE", f"{self.base}/corp_windows_process", None))

    def test_read_answer_is_the_complete_entry(self) -> None:
        (entry,) = _golden("splunk-macro-args.get.json")["entry"]
        self.assertEqual(entry["name"], stanza(self.args))
        compiled = _json(DRIFT / "compiled.json")
        self.assertEqual(differences(compiled, {"entry": [entry]}), ("in_sync", []))


def state_problems(path: Path) -> list[str]:
    """What a reader of .opentide/states/splunk-macros/<tenant>.json refuses (deployment_state_shape)."""
    text = _read(path)
    doc = json.loads(text)
    problems = [e.message for e in jsonschema.Draft202012Validator(_json(STATE_SCHEMA)).iter_errors(doc)]
    if problems:
        return problems
    if doc["tenant"] != path.stem:
        problems.append("tenant differs from the file's stem")
    keys = [(e["app"], e["name"], e["arity"]) for e in doc["entries"]]
    if len(keys) != len(set(keys)):
        problems.append("an (app, name, arity) appears twice")
    if keys != sorted(keys):
        problems.append("entries are not sorted by app, name, arity")
    if json.dumps(doc, indent=2, sort_keys=True) + "\n" != text:
        problems.append("not in canonical form")
    return problems


class StateTests(unittest.TestCase):
    def test_valid(self) -> None:
        paths = sorted((STATE / "valid").glob("*.json"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(name=path.name):
                self.assertEqual(state_problems(path), [])

    def test_invalid(self) -> None:
        self.assertEqual({p.name for p in (STATE / "invalid").glob("*.json")}, STATE_INVALID)
        for path in sorted((STATE / "invalid").glob("*.json")):
            with self.subTest(name=path.name):
                self.assertNotEqual(state_problems(path), [])

    def test_spec_example_is_the_valid_fixture(self) -> None:
        section = _read(SPEC).split("#### Deployment state", 1)[1].split("####", 1)[0]
        (block,) = re.findall(r"```json\n(.*?)```", section, flags=re.S)
        self.assertEqual(json.loads(block), _json(STATE / "valid" / "splunk-prod.json"))


class DriftTests(unittest.TestCase):
    def test_parity(self) -> None:
        mapping = _json(DRIFT / "cases.json")
        for held in sorted((DRIFT / "held").glob("*.json")):
            with self.subTest(case=held.stem):
                compiled_name = mapping.get(held.stem, {}).get("compiled")
                compiled = _json(DRIFT / "compiled" / f"{compiled_name}.json") if compiled_name else _json(DRIFT / "compiled.json")
                state, diffs = differences(compiled, _json(held))
                self.assertEqual({"state": state, "differences": diffs}, _json(DRIFT / "expected" / held.name))

    def test_compiled_is_the_complete_fixture(self) -> None:
        entry = _toml("splunk-macros.toml")["macros"][0]
        compiled = _json(DRIFT / "compiled.json")
        self.assertEqual(update_body({**entry, "args": compiled["args"]}), update_body(entry))
        self.assertEqual((compiled["name"], compiled["arity"], compiled["app"]), (entry["name"], len(entry["args"]), entry["app"]))


class RfcTests(unittest.TestCase):
    def _section(self, words: str) -> str:
        text = _read(RFC)
        match = re.search(rf"^### \d+\. [^\n]*{words}[^\n]*$", text, flags=re.MULTILINE | re.IGNORECASE)
        self.assertIsNotNone(match, words)
        rest = text[match.end():]
        stop = re.search(r"^#{1,3} ", rest, flags=re.MULTILINE)
        return rest[: stop.start()] if stop else rest

    def test_files_equal_the_fixtures(self) -> None:
        for words, name in (("complete block", "splunk-macros.toml"), ("minimal block", "splunk-macros-minimal.toml")):
            with self.subTest(words=words):
                blocks = [tomllib.loads(b) for b in re.findall(r"```toml\n(.*?)```", self._section(words), flags=re.S)]
                self.assertIn(_toml(name), blocks)

    def test_rule_blocks_call_the_macros(self) -> None:
        for words, call in (("complete block", "`corp_process_by_user("), ("minimal block", "`corp_windows_auth`")):
            blocks = [yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)```", self._section(words), flags=re.S)]
            (rule,) = [b for b in blocks if isinstance(b, dict) and "configurations" in b]
            self.assertIn(call, rule["configurations"]["splunk"]["query"])

    def test_requests_equal_the_goldens(self) -> None:
        shown = [json.loads(b) for b in re.findall(r"```json\n(.*?)```", self._section("request"), flags=re.S)]
        for path in sorted(GOLDEN.glob("splunk-macro-*.api.json")):
            with self.subTest(golden=path.name):
                self.assertIn(_json(path), shown)

    def test_every_spec_code_has_a_row(self) -> None:
        section = self._section("validation")
        for code in sorted(CODES):
            self.assertIn(f"`{code}`", section, code)

    def test_header(self) -> None:
        text = _read(RFC)
        for line in ("- **Type:** platform", "- **Status:** accepted", "opentidehq/opentide#3554", "opentidehq/opentide#3555"):
            self.assertIn(line, text)


if __name__ == "__main__":
    unittest.main()
