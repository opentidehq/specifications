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
from pathlib import Path
from typing import Any

import mir_reference as mir
import yaml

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
PAGES = {path.stem: tomllib.loads(path.read_text(encoding="utf-8")) for path in sorted((ROOT / "lints" / "pages").glob("*.toml"))}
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
                if key == "paths" and {"", ".", ".."} & set(value.split("/")):
                    yield "lint_invalid_value", f"{where}.{key}: {value} can match no path"


def faults(policy: dict) -> list[tuple[str, str]]:
    """What is wrong with one ``lint.toml``: (code, message) pairs.

    Platform, tenant, status and priority names need the workspace, so they are not checked here.
    """
    found: list[tuple[str, str]] = []
    twice: set[str] = set()
    for table, body in policy.items():
        if table == "codes":
            found += _levels(body, "[codes]")
            twice.update(body if isinstance(body, dict) else ())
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


def _segment(pattern: str, text: str) -> bool:
    """``*`` is any run of characters, ``?`` is one, and every other character is itself."""
    row = [False] * len(text) + [True]
    for char in reversed(pattern):
        after = row
        row = [False] * (len(text) + 1)
        for j in range(len(text), -1, -1):
            if char == "*":
                row[j] = after[j] or (j < len(text) and row[j + 1])
            else:
                row[j] = j < len(text) and char in ("?", text[j]) and after[j + 1]
    return row[0]


def _path(path: str, pattern: str) -> bool:
    """A segment that is exactly ``**`` is any run of segments, none too. Any other matches one."""
    left = path.split("/")
    row = [False] * len(left) + [True]
    for part in reversed(pattern.split("/")):
        after = row
        row = [False] * (len(left) + 1)
        for j in range(len(left), -1, -1):
            if part == "**":
                row[j] = after[j] or (j < len(left) and row[j + 1])
            else:
                row[j] = j < len(left) and after[j + 1] and _segment(part, left[j])
    return row[0]


def applies(conditions: dict, rule: dict, platform: str | None) -> bool:
    """A finding on a block is judged by that block. One on the object needs one block that meets every condition."""
    blocks = rule.get("blocks", [])
    if platform is not None:
        blocks = [b for b in blocks if b["platforms"] == platform]
    return any(_matches(conditions, rule, block) for block in blocks or [None])


def _set(table: dict, name: str, scopes: tuple[str | None, ...]) -> tuple[str, str] | None:
    """What a table says of a code or group: the level, and the name it is written under.

    A setting on a replaced code counts for the code that replaced it, in the old code's language or
    platform, unless the table sets the new code too.
    """
    if name in table:
        return table[name], name
    old = [code for scope, codes in PAGES.get(name, {}).get("replaces", {}).items() if scope in scopes for code in codes if code in table]
    return min(((table[code], code) for code in old), key=lambda found: LEVELS.index(found[0]), default=None)


def resolve(policy: dict, code: str, rule: dict, platform: str | None = None, case: str | None = None, language: str | None = None) -> dict:
    """The level of a finding, the setting it came from, and whether a comment may allow it. *policy* is merged.

    *case* is the ``when`` of the lint's case that the finding is, if it is one.
    """
    lint = CATALOGUE[code]
    level, source, allow = lint["level"], "default", True
    if case is not None:
        level, source = next(c["level"] for c in lint["cases"] if c["when"] == case), f"default: {case}"
    if "severity" in policy.get(lint["check"], {}):
        level, source = policy[lint["check"]]["severity"], f"[{lint['check']}] severity"
    for name in (lint["group"], code):
        if found := _set(policy.get("codes", {}), name, (language, platform)):
            level, source = found[0], f"[codes] {found[1]}"
    for entry in policy.get("overrides", []):
        found = _set(entry["codes"], code, (language, platform)) or _set(entry["codes"], lint["group"], ())
        if found and applies(entry["conditions"], rule, platform):
            level, source = found[0], f"override {entry['name']}"
            allow = entry.get("allow", allow)
    return {"level": level, "from": source, "allow": allow}


def resolve_places(policy: dict, code: str, places: list[dict], needs: int = 1, case: str | None = None) -> dict | None:
    """The level of a workspace finding: the highest of its places, or None when too few places are left.

    A place is ``{"rule", "platform"}``, and ``"allowed": True`` when a comment there names the code.
    """
    left = []
    for place in places:
        found = resolve(policy, code, place["rule"], place.get("platform"), case)
        if found["level"] != "off" and not (place.get("allowed") and found["allow"]):
            left.append(found)
    return min(left, key=lambda found: LEVELS.index(found["level"])) if len(left) >= needs else None


def fold(found: list[dict], needs: int = 1) -> list[dict]:
    """One finding for each key, from the places left, each with the level it has there.

    A place is ``{"path", "platform", "line", "key", "level", "selected"}``: a platform block, once.
    """
    keys: dict[str, dict] = {}
    for place in sorted(found, key=lambda place: place["path"]):
        keys.setdefault(place["key"], {}).setdefault((place["path"], place["platform"]), place)
    out = []
    for key, blocks in keys.items():
        places = list(blocks.values())
        shown = next((place["path"] for place in places if place["selected"]), None)
        if len(places) >= needs and shown:
            level = min((place["level"] for place in places), key=LEVELS.index)
            out.append({"key": key, "path": shown, "level": level, "places": [[place["path"], place["line"]] for place in places]})
    return out


def fails(levels: list[str], strict: bool) -> bool:
    return strict and ("error" in levels or "warning" in levels)


# --- Allow comments -----------------------------------------------------------------------------

ALLOW = re.compile(r"#\s*opentide:allow\b(?P<rest>.*)$")


def comments(text: str) -> list[dict]:
    """Each allow comment of a YAML file: its line, the lines it covers, its codes and its reason.

    The YAML scanner says where the scalars are. A ``#`` inside one is text, whatever its style.
    """
    lines, found = text.splitlines(), []
    # For each line, the columns that hold something else than a comment end here.
    used: dict[int, int] = {}
    below: dict[int, int] = {}
    for token in yaml.scan(text):
        start, end = token.start_mark, token.end_mark
        if isinstance(token, yaml.ScalarToken) and token.style in ("|", ">"):
            # The block's text runs from the line after its header to its last line that is not blank.
            last = end.line if end.column else end.line - 1
            while last > start.line and not lines[last].strip():
                last -= 1
            below[start.line] = last
            for number in range(start.line + 1, last + 1):
                used[number] = len(lines[number]) + 1
        elif end.index > start.index:
            for number in range(start.line, end.line + 1):
                used[number] = max(used.get(number, 0), end.column if number == end.line else len(lines[number]) + 1)
    keys = {line: below[line] for line in below}
    for number, line in enumerate(lines):
        match = ALLOW.search(line, min(used.get(number, 0), len(line)))
        if not match:
            continue
        codes, _, reason = match["rest"].partition("--")
        first = number
        if number not in used:
            # A comment on its own line covers the next line that is not blank and not a comment.
            first = next((n for n in range(number + 1, len(lines)) if n in used), number)
        found.append({"line": number + 1, "covers": [first + 1, keys.get(first, first) + 1], "codes": [c for c in re.split(r"[,\s]+", codes) if c], "reason": reason.strip()})
    return found


def allow(text: str, findings: list[dict], ran: set[str] | None = None) -> tuple[list[dict], list[dict]]:
    """The findings that stay, those of the comments themselves included, and the ones a comment allows.

    *ran* holds the codes that were looked for. A comment on any other is not called unused.
    """
    reasons: dict[int, str] = {}
    extra: list[dict] = []
    for comment in comments(text):
        if not comment["codes"] or not comment["reason"]:
            extra.append({"code": "allow_reason_missing", "line": comment["line"]})
            continue
        for code in comment["codes"]:
            if code not in CATALOGUE:
                extra.append({"code": "allow_code_unknown", "line": comment["line"]})
                continue
            names = {code} | {new for new, page in PAGES.items() if any(code in old for old in page.get("replaces", {}).values())}
            hit = [i for i, f in enumerate(findings) if f["code"] in names and comment["covers"][0] <= f["line"] <= comment["covers"][1]]
            if not hit and (ran is None or names & ran):
                extra.append({"code": "allow_unused", "line": comment["line"]})
            for i in hit:
                if findings[i].get("allow", True):
                    reasons.setdefault(i, comment["reason"])
    stay = [f for i, f in enumerate(findings) if i not in reasons]
    return stay + extra, [{**findings[i], "reason": reasons[i]} for i in sorted(reasons)]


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
    many = "%" if test.get("wildcards", "*?") == "%_" else "*"
    # A lone wildcard asks that the field exists. Beside other values it makes them pointless.
    return test["op"] == "glob" and len(test["values"]) > 1 and any(text and set(text) == {many} for text in _texts(test))


def _length(limit: Any) -> int | None:
    """A duration, or None when it is absent or open."""
    limit = limit.get("value") if isinstance(limit, dict) else limit
    return mir.duration(limit) if isinstance(limit, str) else None


def _span(plans: dict) -> int:
    """The longest time that the rows behind one result can lie apart, as the query says it."""
    spans = [0]
    for node in mir.nodes(plans):
        kind = node.get("node")
        if kind == "sequence":
            within = _length(node.get("within"))
            spans += [within - (node.get("edge") == "splits")] if within else []
            spans += [_length(step.get("within")) or 0 for step in node.get("steps", [])]
        elif kind == "hop":
            spans.append(_length(node.get("size")) or 0)
        elif kind == "session":
            spans.append(_length(node.get("max_span")) or 0)
        elif kind == "window" and isinstance(node.get("frame"), dict):
            span = node["frame"].get("span")
            ends = [_length(end) for end in span] if isinstance(span, list) else [None]
            spans.append(0 if None in ends else ends[1] - ends[0])
    return max(spans)


def enough(every: int, lookback: int, delay: int, span: int, arrival: int) -> bool:
    """RFC 0048, section 6.1, in the MIR's smallest unit of time."""
    return lookback + delay + 1 >= every + span + (arrival if arrival > delay else delay + 1)


def _schedule_gap(module: dict, arrival: int) -> bool:
    schedule = (module.get("alert") or {}).get("schedule", {})
    every, lookback, delay = (_length(schedule.get(key)) for key in ("every", "lookback", "delay"))
    if every is None or lookback is None or schedule.get("stream") or schedule.get("reruns") or schedule.get("hours"):
        return False
    delay = delay or 0
    if schedule.get("edges", "[)") != "[)" or (arrival and any(n.get("clock") == "arrived" for n in mir.nodes(module["plans"]))):
        return False
    if snap := _length(schedule.get("snap")):
        if arrival > delay or any(value % snap for value in (every, lookback, delay)):
            return False
    return not enough(every, lookback, delay, _span(module["plans"]), arrival)


def _reads_a_source(plans: dict, name: str, seen: frozenset = frozenset()) -> bool:
    parts = [part for part in mir.nodes(plans[name]) if "node" in part]
    return any(p["node"] == "source" or p["node"] == "ref" and p["plan"] not in seen and _reads_a_source(plans, p["plan"], seen | {name}) for p in parts)


def _recomputed(module: dict) -> bool:
    plans, counts = module["plans"], {}
    for part in mir.nodes(plans):
        if part.get("node") == "ref":
            counts[part["plan"]] = counts.get(part["plan"], 0) + 1
    return any(count > 1 and name not in module.get("once", []) and _reads_a_source(plans, name) for name, count in counts.items())


FOLDED = ("eq", "prefix", "suffix", "contains", "word")


def _case_folded(test: dict, folds: list[str]) -> bool:
    """*folds* are the operators that the language has a form of that ignores case."""
    call, values = test["test"].get("call"), _texts(test)
    if call not in ("lower", "upper") or test["op"] not in FOLDED or test["op"] not in folds or "field" not in test["test"]["args"][0]:
        return False
    return len(values) == len(test["values"]) > 0 and all(v.isascii() and v == getattr(v, call)() for v in values)


def lint(module: dict, folds: list[str] | None = None, arrival: str | None = None) -> list[str]:
    """The codes of the lints this module can raise on its own, sorted.

    *arrival* is the delay a person declared for the sources the module reads.
    """
    found: set[str] = set()
    for test in _tests(module):
        if _always_true(test):
            found.add("test_always_true")
        if _case_folded(test, folds or []):
            found.add("case_folded_compare")
    if _recomputed(module):
        found.add("result_recomputed")
    if _schedule_gap(module, mir.duration(arrival) if arrival else 0):
        found.add("schedule_gap")
    return sorted(found)
