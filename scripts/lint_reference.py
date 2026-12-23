#!/usr/bin/env python3
"""A reference reading of specs/linting.md: the settings, the levels, the allow comments and a few lints.

It is not the opentide implementation. It exists so that the spec's rules can be run: the fixtures of
``fixtures/linting/`` hold cases, and ``scripts/test_linting.py`` compares them with what this module
answers. The lints here are the ones a walk over a MIR module can find on its own; the rest need the
analyses the spec describes.
"""

from __future__ import annotations

import difflib
import re
import tomllib
from collections.abc import Iterator
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import mir_reference as mir

ROOT = Path(__file__).resolve().parents[1]
LEVELS = ("error", "warning", "advisory", "info", "off")
GROUPS = ("reliability", "evasion", "performance", "noise", "triage", "tests", "hygiene", "portability")
CHECKS = ("filenames", "metadata", "recommended", "placeholders", "queries", "rules", "tests")
SEVERITIES = ("Informational", "Low", "Medium", "High", "Critical")
KINDS = ("threat", "objective", "rule")
USES = ("aggregate", "threshold", "join", "sequence", "baseline")
# A condition, and where its value is: on the object, or on a platform block.
OBJECT_KEYS = ("kinds", "paths", "objective_priority")
BLOCK_KEYS = ("platforms", "tenants", "severity", "status", "flags", "uses")
OWN_KEYS = {"filenames": {"style", "pattern", "threats", "objectives", "rules"}, "metadata": {"required"}, "queries": {"max_runtime"}}
CATALOGUE = {lint["code"]: lint for lint in tomllib.loads((ROOT / "lints" / "catalogue.toml").read_text(encoding="utf-8"))["lints"]}


# --- The file -----------------------------------------------------------------------------------


def _levels(table: Any, where: str, check: str | None = None) -> Iterator[tuple[str, str]]:
    """The faults of a table of codes and levels. Only a check's own table refuses groups."""
    if not isinstance(table, dict):
        yield "lint_invalid_value", f"{where} is not a table"
        return
    for name, level in table.items():
        if name not in CATALOGUE and (check or name not in GROUPS):
            near = difflib.get_close_matches(name, [*CATALOGUE, *([] if check else GROUPS)], 1)
            yield "lint_unknown_code", f"{where}: {name}" + (f". Did you mean {near[0]}?" if near else "")
        elif check and CATALOGUE[name]["check"] != check:
            yield "lint_unknown_code", f"{where}: {name} belongs to [{CATALOGUE[name]['check']}.codes]"
        if level not in LEVELS:
            yield "lint_invalid_value", f"{where}.{name}: {level!r}"


def _conditions(table: Any, where: str) -> Iterator[tuple[str, str]]:
    if not isinstance(table, dict):
        yield "lint_invalid_value", f"{where} is not a table"
        return
    if not table:
        yield "lint_empty_conditions", where
    known = {"kinds": KINDS, "severity": SEVERITIES, "uses": USES}
    for key, values in table.items():
        if key not in OBJECT_KEYS + BLOCK_KEYS:
            yield "lint_unknown_key", f"{where}.{key}"
        elif not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
            yield "lint_invalid_value", f"{where}.{key} is not a list of texts"
        elif not values:
            yield "lint_empty_conditions", f"{where}.{key}"
        else:
            for value in values:
                if value not in known.get(key, (value,)):
                    yield "lint_unknown_selector", f"{where}.{key}: {value}"


def faults(policy: dict) -> list[tuple[str, str]]:
    """What is wrong with one ``lint.toml``: (code, message) pairs.

    Platform, tenant, status and priority names need the workspace, so they are not checked here.
    """
    found: list[tuple[str, str]] = []
    twice: dict[str, str] = {}
    for table, body in policy.items():
        if table == "codes":
            found += _levels(body, "[codes]")
            twice.update(dict.fromkeys(body if isinstance(body, dict) else (), "[codes]"))
        elif table in CHECKS:
            if not isinstance(body, dict):
                found.append(("lint_invalid_value", f"[{table}] is not a table"))
                continue
            for key, value in body.items():
                if key == "codes":
                    found += _levels(value, f"[{table}.codes]", table)
                elif key == "enabled" and not isinstance(value, bool) or key == "severity" and value not in LEVELS[:4]:
                    found.append(("lint_invalid_value", f"[{table}].{key}: {value!r}"))
                elif key not in {"enabled", "severity"} | OWN_KEYS.get(table, set()):
                    found.append(("lint_unknown_key", f"[{table}].{key}"))
        elif table != "overrides":
            found.append(("lint_unknown_key", f"[{table}]"))
    for check in CHECKS:
        body = policy.get(check)
        for code in body.get("codes", {}) if isinstance(body, dict) else ():
            if code in twice:
                found.append(("lint_code_twice", f"{code} is in [codes] and [{check}.codes]"))
    names: set[str] = set()
    for number, entry in enumerate(policy.get("overrides", []), 1):
        name = entry.get("name")
        where = f"[[overrides]] {name or number}"
        found += [("lint_missing_key", f"{where}: {key}") for key in ("name", "conditions", "codes") if key not in entry]
        found += [("lint_unknown_key", f"{where}: {key}") for key in entry if key not in ("name", "conditions", "codes", "allow")]
        if "name" in entry and (not isinstance(name, str) or not name.strip()):
            found.append(("lint_invalid_value", f"{where}: name"))
        elif name in names:
            found.append(("lint_duplicate_name", where))
        names.add(str(name))
        if "conditions" in entry:
            found += _conditions(entry["conditions"], f"{where}: conditions")
        if "codes" in entry:
            found += _levels(entry["codes"], f"{where}: codes")
            if entry["codes"] == {}:
                found.append(("lint_missing_key", f"{where}: codes is empty"))
        if not isinstance(entry.get("allow", True), bool):
            found.append(("lint_invalid_value", f"{where}: allow"))
    return found


def merge(*layers: dict) -> dict:
    """The layers of ``lint.toml``, first to last. Overrides merge by name, whole and in place."""
    out: dict[str, Any] = {}
    for layer in layers:
        for table, body in layer.items():
            if table == "overrides":
                entries = out.setdefault("overrides", [])
                for entry in body:
                    at = [i for i, old in enumerate(entries) if old["name"] == entry["name"]]
                    entries[at[0] if at else len(entries) : at[0] + 1 if at else len(entries)] = [entry]
                continue
            if table != "codes":
                into = out.setdefault(table, {})
                into.update({k: v for k, v in body.items() if k != "codes"})
                body = body.get("codes", {})
            for code, level in body.items():
                # One code has one setting, whichever table spells it.
                out.setdefault("codes", {})[code] = level
    return out


# --- Levels -------------------------------------------------------------------------------------


def _matches(conditions: dict, rule: dict, block: dict | None) -> bool:
    for key, wanted in conditions.items():
        have = rule.get(key) if key in OBJECT_KEYS else (block or {}).get(key)
        have = [] if have is None else have if isinstance(have, list) else [have]
        if key == "paths":
            hit = any(_path(path, pattern) for path in have for pattern in wanted)
        else:
            hit = bool(set(have) & set(wanted))
        if not hit:
            return False
    return True


def _path(path: str, pattern: str) -> bool:
    """``**`` is any number of folders, ``*`` and ``?`` stay within one."""
    left, right = path.split("/"), pattern.split("/")

    def walk(i: int, j: int) -> bool:
        if j == len(right):
            return i == len(left)
        if right[j] == "**":
            return any(walk(k, j + 1) for k in range(i, len(left) + 1))
        return i < len(left) and fnmatchcase(left[i], right[j]) and walk(i + 1, j + 1)

    return walk(0, 0)


def applies(conditions: dict, rule: dict, platform: str | None) -> bool:
    """A finding on a block is judged by that block. One on the object needs one block that meets every condition."""
    blocks = rule.get("blocks", [])
    if platform is not None:
        blocks = [b for b in blocks if b["platforms"] == platform]
    return any(_matches(conditions, rule, block) for block in blocks or [None])


def resolve(policy: dict, code: str, rule: dict, platform: str | None = None, visibility: bool = True) -> dict:
    """The level of a finding, the setting it came from, and whether a comment may allow it. *policy* is merged."""
    lint = CATALOGUE[code]
    level, source, allow = lint["level"], "default", True
    if not visibility and "level_without_visibility" in lint:
        level = lint["level_without_visibility"]
    if "severity" in policy.get(lint["check"], {}):
        level, source = policy[lint["check"]]["severity"], f"[{lint['check']}] severity"
    for name in (lint["group"], code):
        if name in policy.get("codes", {}):
            level, source = policy["codes"][name], f"[codes] {name}"
    for entry in policy.get("overrides", []):
        named = [name for name in (code, lint["group"]) if name in entry["codes"]]
        if named and applies(entry["conditions"], rule, platform):
            level, source = entry["codes"][named[0]], f"override {entry['name']}"
            allow = entry.get("allow", allow)
    return {"level": level, "from": source, "allow": allow}


def fails(levels: list[str], strict: bool) -> bool:
    return strict and ("error" in levels or "warning" in levels)


# --- Allow comments -----------------------------------------------------------------------------

ALLOW = re.compile(r"(?:^|\s)#\s*opentide:allow\b(?P<rest>.*)$")
BLOCK = re.compile(r"^(?P<indent>\s*)(?:- +)?[^\s#][^#]*?[:-]\s+[|>][-+0-9]*\s*(?:#.*)?$")


def comments(text: str) -> list[dict]:
    """Each allow comment of a YAML file: its line, the lines it covers, its codes and its reason."""
    lines, found, inside = text.splitlines(), [], None
    ends: dict[int, int] = {}
    for number, line in enumerate(lines, 1):
        indent = len(line) - len(line.lstrip())
        if inside and line.strip() and indent <= inside[1]:
            inside = None
        if inside:
            # The text of a block scalar holds no YAML comment.
            ends[inside[0]] = number
            continue
        if block := BLOCK.match(line):
            inside = (number, len(block["indent"]))
            ends[number] = number
        if match := ALLOW.search(line):
            codes, _, reason = match["rest"].partition("--")
            alone = line.lstrip().startswith("#")
            found.append({"line": number, "alone": alone, "codes": [c for c in re.split(r"[,\s]+", codes) if c], "reason": reason.strip()})
    for comment in found:
        first = comment["line"]
        if comment.pop("alone"):
            # A comment on its own line covers the next line that is not a comment.
            first = next((n for n in range(first + 1, len(lines) + 1) if lines[n - 1].strip() and not lines[n - 1].lstrip().startswith("#")), first)
        comment["covers"] = [first, ends.get(first, first)]
    return found


def allow(text: str, findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """The findings that stay, those of the comments themselves included, and the ones a comment allows."""
    allowed: list[dict] = []
    extra: list[dict] = []
    for comment in comments(text):
        if not comment["codes"] or not comment["reason"]:
            extra.append({"code": "allow_reason_missing", "line": comment["line"]})
            continue
        for code in comment["codes"]:
            if code not in CATALOGUE:
                extra.append({"code": "allow_code_unknown", "line": comment["line"]})
                continue
            hit = [f for f in findings if f["code"] == code and comment["covers"][0] <= f["line"] <= comment["covers"][1]]
            if not hit:
                extra.append({"code": "allow_unused", "line": comment["line"]})
            allowed += [{**f, "reason": comment["reason"]} for f in hit if f.get("allow", True) and all(a["line"] != f["line"] or a["code"] != code for a in allowed)]
    gone = {(f["code"], f["line"]) for f in allowed}
    return [f for f in findings if (f["code"], f["line"]) not in gone] + extra, allowed


# --- Lints on a module --------------------------------------------------------------------------


def _tests(module: dict) -> Iterator[dict]:
    return (part for part in mir.nodes(module) if "test" in part and "op" in part)


def _texts(test: dict) -> list[str]:
    return [v["const"] for v in test["values"] if isinstance(v.get("const"), str)]


def _always_true(test: dict) -> bool:
    if test.get("match", "any") != "any" or test.get("negated"):
        return False
    if test["op"] in ("contains", "prefix", "suffix"):
        return "" in _texts(test)
    return test["op"] == "glob" and any(text and set(text) == {"*"} for text in _texts(test))


def _covers(short: str, long: str, test: dict) -> bool:
    if test.get("case", "exact") != "exact":
        short, long = mir.ascii_fold(short), mir.ascii_fold(long)
    how = {"contains": short in long, "prefix": long.startswith(short), "suffix": long.endswith(short)}
    return bool(short) and short != long and how.get(test["op"], False)


def _length(limit: Any) -> int | None:
    """A duration, or None when it is absent or open."""
    limit = limit.get("value") if isinstance(limit, dict) else limit
    return mir.duration(limit) if isinstance(limit, str) else None


def _span(plans: dict) -> int:
    return max([_length(n.get("within")) or 0 for n in mir.nodes(plans) if n.get("node") == "sequence"], default=0)


def lint(module: dict) -> list[str]:
    """The codes of the lints this module can raise on its own, sorted."""
    found: set[str] = set()
    for test in _tests(module):
        texts = _texts(test)
        if _always_true(test):
            found.add("test_always_true")
        elif test.get("match", "any") == "any" and any(_covers(a, b, test) for a in texts for b in texts):
            found.add("value_covered")
        call = test["test"].get("call")
        if call in ("lower", "upper") and "field" in test["test"]["args"][0] and all("const" in v for v in test["values"]):
            found.add("case_folded_compare")
    reads = [part["plan"] for part in mir.nodes(module["plans"]) if part.get("node") == "ref"]
    for name in set(reads):
        source = any(part.get("node") == "source" for part in mir.nodes(module["plans"][name]))
        if source and reads.count(name) > 1 and name not in module.get("once", []):
            found.add("result_recomputed")
    schedule = (module.get("alert") or {}).get("schedule", {})
    every, lookback = _length(schedule.get("every")), _length(schedule.get("lookback"))
    if every is not None and lookback is not None and lookback < every + _span(module["plans"]):
        found.add("schedule_gap")
    return sorted(found)
