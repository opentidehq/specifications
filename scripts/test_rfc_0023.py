#!/usr/bin/env python3
"""Consistency tests for RFC 0023 (backtesting and alert budgets) and specs/backtest.md.

The validator, the resolver and the status function below are a reference reading of the spec's
"The budget file", "Which budget applies", "Statuses and levels" and "Exit codes". They are not
the opentide implementation.

Conventions of this reading, each stated in the spec:

* **Source names.** `budget.from` names a key's source as `[budget]` (the bundled `[budget]` and the
  workspace's `[budget]` alike: the bundled file ships that table, 4.7, so a default is a `[budget]`
  value), `override <name>`, `exception <name>` or `as breach` (4.4 step 4: `unmeasured` and
  `estimated_breach` taken from the resolved `breach`, or `estimated_breach` capped at it). A key with no
  default that nothing set (`max_increase`) resolves to `None` and is sourced `[budget]`. There is no
  `default` source.
* **Today.** Every date check uses the pinned date `TODAY` (2026-12-13), never the clock.
* **Resolution fixtures** (`fixtures/backtest/resolution/*.toml`) hold the file under `[config]` (or
  `config_file`, a path relative to the fixture) and `[[case]]` entries; a key left out of `expect` is
  `None`.
* **Status fixtures** (`fixtures/backtest/status/*.toml`) hold named resolved `[budgets.*]` and cases.
"""

from __future__ import annotations

import datetime
import itertools
import math
import re
import tomllib
import unittest
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RFC = ROOT / "rfcs" / "0023-backtesting-and-alert-budgets.md"
SPEC = ROOT / "specs" / "backtest.md"
FIXTURES = ROOT / "fixtures" / "backtest"
TODAY = datetime.date(2026, 12, 13)

LEVELS = ["off", "info", "warning", "error"]  # ordered
SEVERITIES = ["Informational", "Low", "Medium", "High", "Critical"]
# Priority order of 6.1: the first that applies wins.
STATUSES = [
    "skipped", "unreachable", "unsupported", "would_deactivate", "excepted",
    "grandfathered", "over", "incomplete", "no_data", "within",
]
CODES = {
    "backtest_unknown_key": "error",
    "backtest_invalid_value": "error",
    "backtest_unknown_selector": "error",
    "backtest_missing_key": "error",
    "backtest_empty_conditions": "error",
    "backtest_duplicate_name": "error",
    "backtest_peak_below_mean": "error",
    "backtest_exception_incomplete": "error",
    "backtest_exception_too_long": "error",
    "backtest_exception_overlap": "error",
    "backtest_exception_expired": "warning",
    "backtest_exception_stale": "warning",
}
BACKTEST_KEYS = {"window", "max_queries_per_rule", "timeout", "max_exception_days"}
BUDGET_KEYS = ["daily_mean", "daily_peak", "max_increase", "breach", "unmeasured", "estimated_breach", "grandfather"]
OVERRIDE_KEYS = {"name", "conditions", *BUDGET_KEYS}
CONDITION_KEYS = {"platforms", "tenants", "severity", "status", "flags"}
EXCEPTION_KEYS = {"name", "rule", "tenants", "reason", "owner", "expires", *BUDGET_KEYS}
TOP_KEYS = {"backtest", "budget", "overrides", "exceptions"}
# The bundled default (4.3). None: no default; resolved at step 4, or not checked (max_increase).
BUNDLED_BUDGET: dict[str, Any] = {
    "daily_mean": 5, "daily_peak": 25, "max_increase": None, "breach": "warning",
    "unmeasured": None, "estimated_breach": None, "grandfather": True,
}
BUNDLED_BACKTEST = {"window": "14d", "max_queries_per_rule": 200, "timeout": "30m", "max_exception_days": 90}
BUDGET_SOURCE = "[budget]"
AS_BREACH = "as breach"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# --- catalogue ---------------------------------------------------------------------------------


class Catalogue:
    def __init__(self, data: dict[str, Any]) -> None:
        self.platforms: dict[str, list[str]] = data["platforms"]
        self.tenants = {t for ts in self.platforms.values() for t in ts}
        self.statuses = set(data["statuses"])
        self.rules = {r["uuid"]: r for r in data["rules"]}

    @classmethod
    def load(cls, path: Path | None = None) -> Catalogue:
        return cls(tomllib.loads(_read(path or FIXTURES / "catalogue.toml")))


# --- values -------------------------------------------------------------------------------------


def _is_number(x: Any) -> bool:
    """A finite number: TOML's `inf` and `nan` are no limit (backtest 1.3)."""
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _duration(x: Any, units: str) -> bool:
    return isinstance(x, str) and re.fullmatch(rf"[1-9][0-9]*[{units}]", x) is not None


def _window_ok(x: Any) -> bool:
    return _duration(x, "d") and 1 <= int(x[:-1]) <= 90


VALUE_CHECKS = {
    "window": _window_ok,
    "max_queries_per_rule": lambda x: _is_int(x) and x >= 1,
    "timeout": lambda x: _duration(x, "mhd"),
    "max_exception_days": lambda x: _is_int(x) and 1 <= x <= 365,
    "daily_mean": lambda x: _is_number(x) and x >= 0,
    "daily_peak": lambda x: _is_int(x) and x >= 0,
    "max_increase": lambda x: _is_number(x) and x >= 0,
    "breach": lambda x: x in LEVELS,
    "unmeasured": lambda x: x in LEVELS,
    "estimated_breach": lambda x: x in LEVELS,
    "grandfather": lambda x: isinstance(x, bool),
}


def _is_date(x: Any) -> bool:
    return isinstance(x, datetime.date) and not isinstance(x, datetime.datetime)


def _str_list(x: Any) -> bool:
    return isinstance(x, list) and all(isinstance(i, str) for i in x)


def _is_uuid(x: Any) -> bool:
    try:
        return isinstance(x, str) and str(uuid.UUID(x)) == x
    except ValueError:
        return False


# --- the validator (4.8) ----------------------------------------------------------------------


def validate_backtest(text: str, catalogue: Catalogue, today: datetime.date = TODAY) -> list[tuple[str, str]]:
    """Findings (code, message) for a backtest.toml; empty when the file is clean."""
    findings: list[tuple[str, str]] = []

    def add(code: str, message: str) -> None:
        assert code in CODES, code
        findings.append((code, message))

    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [("backtest_invalid_value", f"unreadable: {exc}")]

    def check_keys(table: dict[str, Any], allowed: set[str], where: str) -> None:
        for key, value in table.items():
            if key not in allowed:
                add("backtest_unknown_key", f"{where}: unknown key {key!r}")
            elif key in VALUE_CHECKS and not VALUE_CHECKS[key](value):
                add("backtest_invalid_value", f"{where}: bad value for {key!r}: {value!r}")

    for key in doc:
        if key not in TOP_KEYS:
            add("backtest_unknown_key", f"unknown table {key!r}")

    section = doc.get("backtest", {})
    if not isinstance(section, dict):
        add("backtest_invalid_value", "[backtest] must be a table")
        section = {}
    check_keys(section, BACKTEST_KEYS, "[backtest]")
    budget = doc.get("budget", {})
    if not isinstance(budget, dict):
        add("backtest_invalid_value", "[budget] must be a table")
        budget = {}
    check_keys(budget, set(BUDGET_KEYS), "[budget]")

    max_days = section.get("max_exception_days", BUNDLED_BACKTEST["max_exception_days"])
    if not VALUE_CHECKS["max_exception_days"](max_days):
        max_days = BUNDLED_BACKTEST["max_exception_days"]

    def entries(name: str) -> list[dict[str, Any]]:
        value = doc.get(name, [])
        if not isinstance(value, list) or not all(isinstance(e, dict) for e in value):
            add("backtest_invalid_value", f"{name} must be an array of tables")
            return []
        return value

    def check_name(entry: dict[str, Any], where: str) -> None:
        if "name" not in entry:
            add("backtest_missing_key", f"{where}: missing name")
        elif not isinstance(entry["name"], str) or not entry["name"].strip():
            add("backtest_invalid_value", f"{where}: name must be a non-blank string")

    overrides = entries("overrides")
    for i, entry in enumerate(overrides):
        where = f"[[overrides]] #{i + 1}"
        check_keys(entry, OVERRIDE_KEYS, where)
        check_name(entry, where)
        conditions = entry.get("conditions")
        if conditions is None:
            add("backtest_missing_key", f"{where}: missing conditions")
        elif conditions == {}:
            add("backtest_empty_conditions", f"{where}: empty conditions")
        elif not isinstance(conditions, dict):
            add("backtest_invalid_value", f"{where}: conditions must be a table")
        else:
            check_conditions(conditions, catalogue, where, add)
        if not any(key in entry for key in BUDGET_KEYS):
            add("backtest_empty_conditions", f"{where}: no budget key")

    exceptions = entries("exceptions")
    for i, entry in enumerate(exceptions):
        where = f"[[exceptions]] #{i + 1}"
        check_keys(entry, EXCEPTION_KEYS, where)
        check_name(entry, where)
        for key in ("reason", "owner"):
            if key not in entry:
                add("backtest_exception_incomplete", f"{where}: missing {key}")
            elif not isinstance(entry[key], str) or not entry[key].strip():
                add("backtest_invalid_value", f"{where}: {key} must be a non-empty string")
        if "expires" not in entry:
            add("backtest_exception_incomplete", f"{where}: missing expires")
        elif not _is_date(entry["expires"]):
            add("backtest_invalid_value", f"{where}: expires must be a date")
        else:
            if (entry["expires"] - today).days > max_days:
                add("backtest_exception_too_long", f"{where}: expires more than {max_days} days from {today}")
            if entry["expires"] < today:
                add("backtest_exception_expired", f"{where}: expired on {entry['expires']}")
        if not any(key in entry for key in BUDGET_KEYS):
            add("backtest_exception_incomplete", f"{where}: no budget key")
        rule = entry.get("rule")
        if rule is None:
            add("backtest_missing_key", f"{where}: missing rule")
        elif not _is_uuid(rule):
            add("backtest_invalid_value", f"{where}: rule must be a lowercase UUID")
        elif rule not in catalogue.rules:
            add("backtest_exception_stale", f"{where}: rule {rule} is not in the catalogue")
        if "tenants" in entry:
            if not _str_list(entry["tenants"]):
                add("backtest_invalid_value", f"{where}: tenants must be a list of names")
            elif rule in catalogue.rules:
                for tenant in entry["tenants"]:
                    if tenant not in catalogue.rules[rule]["tenants"]:
                        add("backtest_exception_stale", f"{where}: the rule does not deploy to {tenant!r}")

    for name, group in (("overrides", overrides), ("exceptions", exceptions)):
        seen: set[str] = set()
        for entry in group:
            if isinstance(entry.get("name"), str):
                if entry["name"] in seen:
                    add("backtest_duplicate_name", f"{name}: duplicate name {entry['name']!r}")
                seen.add(entry["name"])

    for i, a in enumerate(exceptions):
        for b in exceptions[i + 1 :]:
            if _is_uuid(a.get("rule")) and a.get("rule") == b.get("rule") and _tenants_overlap(a, b):
                add("backtest_exception_overlap", f"exceptions {a.get('name')!r} and {b.get('name')!r} cover one rule and tenant")

    # Resolution-based check, only on a file whose values are otherwise sound.
    structural = {"backtest_unknown_key", "backtest_invalid_value", "backtest_unknown_selector",
                  "backtest_empty_conditions", "backtest_exception_incomplete", "backtest_missing_key"}
    if not any(code in structural for code, _ in findings):
        reported: set[tuple[Any, ...]] = set()
        for rule in catalogue.rules.values():
            for tenant in rule["tenants"]:
                values, sources, _ = resolve_budget(doc, rule, tenant, today)
                if values["daily_peak"] < values["daily_mean"]:
                    key = (sources["daily_mean"], sources["daily_peak"], values["daily_mean"], values["daily_peak"])
                    if key not in reported:
                        reported.add(key)
                        add("backtest_peak_below_mean",
                            f"daily_peak {values['daily_peak']} < daily_mean {values['daily_mean']} "
                            f"(mean from {sources['daily_mean']}, peak from {sources['daily_peak']})")
    return findings


def _tenants_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """4.4: two exceptions overlap when both list a common tenant or both have no `tenants`.
    An all-tenant exception and one with `tenants` do not: the one with `tenants` applies."""
    ta, tb = a.get("tenants"), b.get("tenants")
    if ta is None and tb is None:
        return True
    if not isinstance(ta, list) or not isinstance(tb, list):
        return False
    return bool(set(ta) & set(tb))


def check_conditions(conditions: dict[str, Any], catalogue: Catalogue, where: str, add: Any) -> None:
    known = {
        "platforms": set(catalogue.platforms),
        "tenants": catalogue.tenants,
        "severity": set(SEVERITIES),
        "status": catalogue.statuses,
    }
    for key, value in conditions.items():
        if key not in CONDITION_KEYS:
            add("backtest_unknown_key", f"{where}: unknown condition {key!r}")
        elif not _str_list(value):
            add("backtest_invalid_value", f"{where}: {key} must be a list of strings")
        elif not value:
            add("backtest_empty_conditions", f"{where}: {key} is an empty list")
        elif key in known:
            for item in value:
                if item not in known[key]:
                    add("backtest_unknown_selector", f"{where}: unknown {key} {item!r}")


# --- the resolver (4.4) -----------------------------------------------------------------------


def _matches(conditions: dict[str, Any], rule: dict[str, Any], tenant: str) -> bool:
    return (
        ("platforms" not in conditions or rule["platform"] in conditions["platforms"])
        and ("tenants" not in conditions or tenant in conditions["tenants"])
        and ("severity" not in conditions or rule["severity"] in conditions["severity"])
        and ("status" not in conditions or rule["status"] in conditions["status"])
        and ("flags" not in conditions or any(f in rule["flags"] for f in conditions["flags"]))
    )


def resolve_budget(
    config: dict[str, Any], rule: dict[str, Any], tenant: str, today: datetime.date = TODAY
) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    """The budget of one rule x tenant result: (values, source of each key, notes). `config` is a parsed backtest.toml."""
    values = dict(BUNDLED_BUDGET)
    sources = dict.fromkeys(BUDGET_KEYS, BUDGET_SOURCE)
    notes: list[str] = []

    def apply(entry: dict[str, Any], source: str) -> None:
        for key in BUDGET_KEYS:
            if key in entry:
                values[key], sources[key] = entry[key], source

    apply(config.get("budget", {}), BUDGET_SOURCE)  # step 1
    for entry in config.get("overrides", []):  # step 2, in file order
        if _matches(entry["conditions"], rule, tenant):
            apply(entry, f"override {entry['name']}")
    live = []
    for entry in config.get("exceptions", []):  # step 3
        if entry["rule"] == rule["uuid"] and ("tenants" not in entry or tenant in entry["tenants"]):
            if entry["expires"] < today:
                notes.append("exception_expired")
            else:
                live.append(entry)
    if live:  # one that lists the tenant beats one for every tenant (4.4); two of a kind is an error
        apply(sorted(live, key=lambda e: "tenants" not in e)[0], "exception " + sorted(live, key=lambda e: "tenants" not in e)[0]["name"])
    for key in ("unmeasured", "estimated_breach"):  # step 4
        if values[key] is None:
            values[key], sources[key] = values["breach"], AS_BREACH
    if LEVELS.index(values["estimated_breach"]) > LEVELS.index(values["breach"]):
        values["estimated_breach"], sources["estimated_breach"] = values["breach"], AS_BREACH
    return values, sources, notes


def level_if_over(values: dict[str, Any], fidelity: str | None) -> str:
    return values["estimated_breach" if fidelity == "estimated" else "breach"]


# --- statuses and levels (6.1) and exit codes (6.2) ----------------------------------------


def _min_level(a: str, b: str) -> str:
    return LEVELS[min(LEVELS.index(a), LEVELS.index(b))]


def _max_level(a: str, b: str) -> str:
    return LEVELS[max(LEVELS.index(a), LEVELS.index(b))]


def breaches(result: dict[str, Any], budget: dict[str, Any]) -> list[str]:
    """The budget keys a result breaches: daily_mean, daily_peak, max_increase (strictly over the limit)."""
    out = []
    mean, peak = result.get("daily_mean", 0), result.get("daily_peak", 0)
    if mean > budget["daily_mean"]:
        out.append("daily_mean")
    if peak > budget["daily_peak"]:
        out.append("daily_peak")
    base = result.get("base")
    if budget.get("max_increase") is not None and has_counts(base) and mean - base["daily_mean"] > budget["max_increase"]:
        out.append("max_increase")
    return out


def has_counts(base: dict[str, Any] | None) -> bool:
    """A base with counts: not missing, unreachable, unsupported or with a null fidelity. A lower bound still counts."""
    return (base is not None and not base.get("unreachable") and not base.get("unsupported")
            and ("fidelity" not in base or base["fidelity"] is not None))


def status_and_level(
    result: dict[str, Any], budget: dict[str, Any], budget_without_exception: dict[str, Any] | None = None
) -> tuple[str, str]:
    """The status of a result (the first of 6.1 that applies) and its level."""
    if result.get("reason") in ("unchanged", "retired"):
        return "skipped", "off"
    if result.get("unreachable"):
        return "unreachable", budget["unmeasured"]
    if result.get("unsupported") or result.get("fidelity") is None:
        return "unsupported", "info"
    if result.get("would_deactivate"):
        return "would_deactivate", _max_level(level_if_over(budget, result.get("fidelity")), "warning")
    over = breaches(result, budget)
    if (result.get("exception") and budget_without_exception is not None and breaches(result, budget_without_exception)
            and (not over or budget["breach"] == "off")):
        return "excepted", "info"
    if over:
        over_level = level_if_over(budget, None if result.get("lower_bound") else result.get("fidelity"))
        base = result.get("base")
        measured = has_counts(base) and not base.get("lower_bound") and base.get("effective_days", 14) >= 3
        if (budget["grandfather"] and measured
                and (base["daily_mean"] > budget["daily_mean"] or base["daily_peak"] > budget["daily_peak"])
                and result["daily_mean"] <= base["daily_mean"] and result["daily_peak"] <= base["daily_peak"]):
            return "grandfathered", _min_level(over_level, "warning")
        return "over", over_level
    if result.get("lower_bound") or result.get("effective_days", 14) < 3:
        return "incomplete", budget["unmeasured"]
    if result.get("source_events", 1000) == 0:
        return "no_data", _min_level("warning", budget["breach"])
    return "within", "off"


def exit_code(results: list[tuple[str, str]], config_error: bool = False) -> int:
    """6.2, from (status, level) pairs."""
    if config_error:
        return 2
    errors = [status for status, level in results if level == "error"]
    if not errors:
        return 0
    return 1


# --- RFC and spec text helpers ---------------------------------------------------------------


def _between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i : text.index(end, i + len(start))]


def _rows(text: str) -> list[list[str]]:
    """Table rows whose first cell is a backticked word, as lists of stripped cells."""
    rows = []
    for line in text.splitlines():
        if re.match(r"^\| `\w+` \|", line):
            rows.append([c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))])
    return rows


def rfc_code_rows(text: str) -> list[tuple[str, str]]:
    return [(r[0].strip("`"), r[1]) for r in _rows(_between(text, "#### 4.8 Validation", "### 5. Measuring")) if r[0].startswith("`backtest_")]


def rfc_status_rows(text: str) -> list[tuple[str, str]]:
    return [(r[0].strip("`"), r[-1]) for r in _rows(_between(text, "#### 6.1 Statuses", "#### 6.2"))]


def rfc_key_table(name: str, doc: Path | None = None) -> set[str]:
    text = _read(doc or RFC)
    end_of_exceptions = "#### 4.4" if (doc or RFC) == RFC else "#### Which budget applies"
    bounds = {
        "backtest": ("**`[backtest]`**", "**`[budget]`, and the same keys"),
        "budget": ("**`[budget]`, and the same keys", "A level is"),
        "overrides": ("**`[[overrides]]`**", "**`conditions`**:"),
        "conditions": ("**`conditions`**:", "A condition matches"),
        "exceptions": ("**`[[exceptions]]`**", end_of_exceptions),
    }
    return {r[0].strip("`") for r in _rows(_between(text, *bounds[name]))}


# --- fixture loading ----------------------------------------------------------------------------


def _fixtures(sub: str) -> list[Path]:
    return sorted((FIXTURES / sub).glob("*.toml"))


def _expected_code(text: str) -> str:
    match = re.match(r"# expect: (\w+)\n", text)
    assert match, "first line must be '# expect: <code>'"
    return match.group(1)


def _codes(findings: list[tuple[str, str]]) -> set[str]:
    return {code for code, _ in findings}


CAT = Catalogue.load()


class ValidatorFixtureTests(unittest.TestCase):
    def test_fixtures_exist(self) -> None:
        self.assertGreaterEqual(len(_fixtures("valid")), 4)
        self.assertGreaterEqual(len(_fixtures("invalid")), 9)
        self.assertGreaterEqual(len(_fixtures("warning")), 2)

    def test_valid_files_have_no_finding(self) -> None:
        for path in _fixtures("valid"):
            with self.subTest(path.name):
                self.assertEqual(validate_backtest(_read(path), CAT), [])

    def test_invalid_files_yield_exactly_their_code(self) -> None:
        for path in _fixtures("invalid"):
            with self.subTest(path.name):
                text = _read(path)
                code = _expected_code(text)
                self.assertTrue(path.stem.startswith(code.removeprefix("backtest_")))
                self.assertEqual(CODES[code], "error")
                self.assertEqual(_codes(validate_backtest(text, CAT)), {code})

    def test_warning_file_yields_only_a_warning(self) -> None:
        for path in _fixtures("warning"):
            with self.subTest(path.name):
                text = _read(path)
                code = _expected_code(text)
                self.assertEqual(CODES[code], "warning")
                self.assertEqual(_codes(validate_backtest(text, CAT)), {code})

    def test_every_code_has_a_fixture(self) -> None:
        covered = {_expected_code(_read(p)) for sub in ("invalid", "warning") for p in _fixtures(sub)}
        self.assertEqual(covered, set(CODES))

    def test_complete_file_is_clean_only_before_expiry(self) -> None:
        text = _read(FIXTURES / "valid" / "complete.toml")
        self.assertEqual(validate_backtest(text, CAT, datetime.date(2027, 1, 15)), [])
        self.assertEqual(_codes(validate_backtest(text, CAT, datetime.date(2027, 1, 16))), {"backtest_exception_expired"})


class ValidatorCaseTests(unittest.TestCase):
    def codes(self, text: str, today: datetime.date = TODAY) -> set[str]:
        return _codes(validate_backtest(text, CAT, today))

    EXC = ('[[exceptions]]\nname = "e"\nrule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"\nreason = "r"\nowner = "o"\n'
           'expires = 2027-01-15\n')

    def test_empty_file_and_unreadable_file(self) -> None:
        self.assertEqual(self.codes(""), set())
        self.assertEqual(self.codes("not toml ["), {"backtest_invalid_value"})

    def test_unknown_keys(self) -> None:
        for text in ('[gate]\nx = 1\n', '[backtest]\nsettle = "1h"\n', '[budget]\nwaive = true\n',
                     '[[overrides]]\nname = "a"\nconditions = { rules = ["x"] }\ndaily_mean = 1\n',
                     self.EXC + 'increase = 1\ndaily_mean = 1\n'):
            with self.subTest(text):
                self.assertIn("backtest_unknown_key", self.codes(text))

    def test_value_types_and_ranges(self) -> None:
        bad = ['[backtest]\nwindow = "0d"\n', '[backtest]\nwindow = "91d"\n', '[backtest]\nwindow = "14h"\n',
               '[backtest]\nwindow = 14\n', '[backtest]\ntimeout = "soon"\n', '[backtest]\nmax_queries_per_rule = 0\n',
               '[backtest]\nmax_exception_days = 0\n', '[backtest]\nmax_exception_days = 366\n',
               '[budget]\ndaily_mean = -1\n', '[budget]\ndaily_mean = "5"\n', '[budget]\ndaily_mean = true\n',
               '[budget]\ndaily_peak = 25.5\n', '[budget]\nmax_increase = -0.5\n', '[budget]\nbreach = "fail"\n',
               '[budget]\nbreach = "Error"\n', '[budget]\nunmeasured = 1\n', '[budget]\ngrandfather = "yes"\n']
        for text in bad:
            with self.subTest(text):
                self.assertEqual(self.codes(text), {"backtest_invalid_value"})
        for text in ('[backtest]\nwindow = "1d"\n', '[backtest]\nwindow = "90d"\n', '[backtest]\ntimeout = "1h"\n',
                     '[backtest]\nmax_exception_days = 365\n', '[budget]\ndaily_mean = 0\ndaily_peak = 0\n',
                     '[budget]\ndaily_mean = 2.5\n', '[budget]\nmax_increase = 0.5\n'):
            with self.subTest(text):
                self.assertEqual(self.codes(text), set())

    def test_expires_must_be_a_date(self) -> None:
        for value in ('"2027-01-15"', "2027-01-15T10:00:00Z", "20270115"):
            with self.subTest(value):
                text = self.EXC.replace("2027-01-15", value) + "daily_mean = 6\ndaily_peak = 30\n"
                self.assertEqual(self.codes(text), {"backtest_invalid_value"})

    def test_selectors(self) -> None:
        def override(cond: str) -> str:
            return f'[[overrides]]\nname = "a"\nconditions = {cond}\ndaily_mean = 1\ndaily_peak = 5\n'
        for cond in ('{ severity = ["high"] }', '{ severity = ["Severe"] }', '{ platforms = ["qradar"] }',
                     '{ tenants = ["nope"] }', '{ status = ["production"] }'):
            with self.subTest(cond):
                self.assertEqual(self.codes(override(cond)), {"backtest_unknown_selector"})
        for cond in ('{ severity = ["Critical"] }', '{ platforms = ["elastic"], tenants = ["splunk-soc-us"] }',
                     '{ status = ["TESTING"] }', '{ flags = ["anything"] }'):
            with self.subTest(cond):
                self.assertEqual(self.codes(override(cond)), set())
        self.assertEqual(self.codes(override('{ severity = "High" }')), {"backtest_invalid_value"})
        rule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"
        tail = 'daily_mean = 6\ndaily_peak = 30\nreason = "r"\nowner = "o"\nexpires = 2027-01-15\n'
        # an exception that names an absent rule or a tenant the rule does not deploy to is stale (a warning), not a selector error
        unknown_rule = f'[[exceptions]]\nname = "e"\nrule = "{rule[:-1]}1"\n{tail}'
        self.assertEqual(self.codes(unknown_rule), {"backtest_exception_stale"})
        elsewhere = f'[[exceptions]]\nname = "e"\nrule = "{rule}"\ntenants = ["splunk-soc-us"]\n{tail}'
        self.assertEqual(self.codes(elsewhere), {"backtest_exception_stale"})
        self.assertEqual(self.codes(elsewhere.replace("splunk-soc-us", "no-such-tenant")), {"backtest_exception_stale"})
        self.assertEqual(self.codes(elsewhere.replace("splunk-soc-us", "sentinel-dev")), set())
        self.assertEqual(self.codes(unknown_rule.replace(rule[:-1] + "1", "NOT-A-UUID")), {"backtest_invalid_value"})

    def test_empty_conditions_and_missing_budget_key(self) -> None:
        for text in ('[[overrides]]\nname = "a"\nconditions = {}\ndaily_mean = 1\n',
                     '[[overrides]]\nname = "a"\nconditions = { severity = [] }\ndaily_mean = 1\n',
                     '[[overrides]]\nname = "a"\nconditions = { severity = ["High"], tenants = [] }\ndaily_mean = 1\n',
                     '[[overrides]]\nname = "a"\nconditions = { severity = ["High"] }\n'):
            with self.subTest(text):
                self.assertEqual(self.codes(text), {"backtest_empty_conditions"})

    def test_missing_keys(self) -> None:
        for text in ('[[overrides]]\ndaily_mean = 2\n',
                     '[[overrides]]\nname = "a"\ndaily_mean = 1\n',
                     '[[overrides]]\nconditions = { severity = ["High"] }\ndaily_mean = 1\n',
                     '[[exceptions]]\nrule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"\nreason = "r"\nowner = "o"\nexpires = 2027-01-15\ndaily_mean = 6\ndaily_peak = 30\n',
                     '[[exceptions]]\nname = "e"\nreason = "r"\nowner = "o"\nexpires = 2027-01-15\ndaily_mean = 6\ndaily_peak = 30\n'):
            with self.subTest(text):
                self.assertEqual(self.codes(text), {"backtest_missing_key"})

    def test_exception_completeness(self) -> None:
        lines = ['name = "e"', 'rule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"', 'reason = "r"', 'owner = "o"',
                 "expires = 2027-01-15", "daily_mean = 6", "daily_peak = 30"]
        for drop in ("reason", "owner", "expires", "daily_mean"):
            kept = [line for line in lines if not line.startswith(drop)]
            if drop == "daily_mean":
                kept = [line for line in kept if not line.startswith("daily_peak")]
            with self.subTest(drop):
                self.assertEqual(self.codes("[[exceptions]]\n" + "\n".join(kept) + "\n"), {"backtest_exception_incomplete"})
        self.assertEqual(self.codes("[[exceptions]]\n" + "\n".join(lines) + "\n"), set())

    def test_expiry_boundaries(self) -> None:
        body = 'rule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"\nreason = "r"\nowner = "o"\ndaily_mean = 6\ndaily_peak = 30\n'

        def exc(expires: str, head: str = "") -> str:
            return f'{head}[[exceptions]]\nname = "e"\n{body}expires = {expires}\n'
        self.assertEqual(self.codes(exc("2027-03-13")), set())  # today + 90
        self.assertEqual(self.codes(exc("2027-03-14")), {"backtest_exception_too_long"})
        self.assertEqual(self.codes(exc("2026-12-13")), set())  # today: the last day
        self.assertEqual(self.codes(exc("2026-12-12")), {"backtest_exception_expired"})
        self.assertEqual(self.codes(exc("2027-03-14", "[backtest]\nmax_exception_days = 91\n")), set())
        self.assertEqual(self.codes(exc("2028-01-01", "[backtest]\nmax_exception_days = 365\n")), {"backtest_exception_too_long"})

    def test_blank_name_and_non_finite_limits(self) -> None:
        override = '[[overrides]]\nname = {}\nconditions = {{ severity = ["High"] }}\ndaily_mean = 1\ndaily_peak = 5\n'
        self.assertEqual(self.codes(override.format('"a"')), set())
        self.assertEqual(self.codes(override.format('""')), {"backtest_invalid_value"})
        self.assertEqual(self.codes(override.format('" "')), {"backtest_invalid_value"})
        self.assertEqual(self.codes(override.format('"\\t"')), {"backtest_invalid_value"})
        for key in ("daily_mean", "max_increase"):
            for value in ("inf", "+inf", "-inf", "nan"):
                with self.subTest(key=key, value=value):
                    self.assertEqual(self.codes(f"[budget]\ndaily_peak = 50\n{key} = {value}\n"), {"backtest_invalid_value"})
            self.assertEqual(self.codes(f"[budget]\ndaily_peak = 50\n{key} = 2.5\n"), set())

    def test_duplicate_names(self) -> None:
        override = '[[overrides]]\nname = "a"\nconditions = {{ severity = ["{}"] }}\ndaily_mean = 1\ndaily_peak = 5\n'
        self.assertEqual(self.codes(override.format("High") + override.format("Low")), {"backtest_duplicate_name"})
        # an override and an exception may share a name
        both = override.format("High") + '[[exceptions]]\nname = "a"\nrule = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"\n' \
            'reason = "r"\nowner = "o"\nexpires = 2027-01-15\ndaily_mean = 3\ndaily_peak = 9\n'
        self.assertEqual(self.codes(both), set())

    def test_exception_overlap(self) -> None:
        def exc(name: str, rule: str, tenants: str = "") -> str:
            return (f'[[exceptions]]\nname = "{name}"\nrule = "{rule}"\n{tenants}daily_mean = 6\ndaily_peak = 30\n'
                    'reason = "r"\nowner = "o"\nexpires = 2027-01-15\n')
        a, b = "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40", "5b8e1c70-3a64-4f0e-9d21-6c4a7e8b2f13"
        self.assertEqual(self.codes(exc("x", a) + exc("y", a)), {"backtest_exception_overlap"})
        # an all-tenant exception and one with `tenants` do not overlap: the one with `tenants` applies (4.4)
        self.assertEqual(self.codes(exc("x", a) + exc("y", a, 'tenants = ["sentinel-dev"]\n')), set())
        both = exc("x", a, 'tenants = ["sentinel-dev", "sentinel-prod"]\n') + exc("y", a, 'tenants = ["sentinel-prod"]\n')
        self.assertEqual(self.codes(both), {"backtest_exception_overlap"})
        self.assertEqual(self.codes(exc("x", a, 'tenants = ["sentinel-dev"]\n') + exc("y", a, 'tenants = ["sentinel-prod"]\n')), set())
        self.assertEqual(self.codes(exc("x", a) + exc("y", b)), set())

    def test_peak_below_mean_after_resolution(self) -> None:
        self.assertEqual(self.codes('[budget]\ndaily_mean = 30\n'), {"backtest_peak_below_mean"})
        self.assertEqual(self.codes('[budget]\ndaily_mean = 30\ndaily_peak = 30\n'), set())
        # the larger mean comes from an override that no rule x tenant escapes
        text = '[[overrides]]\nname = "m"\nconditions = { severity = ["High"] }\ndaily_mean = 30\n'
        findings = validate_backtest(text, CAT)
        self.assertEqual(_codes(findings), {"backtest_peak_below_mean"})
        self.assertIn("override m", findings[0][1])
        # an override matching no rule of the catalogue (a Critical rule does not exist there) breaks nothing
        self.assertEqual(self.codes(text.replace("High", "Critical")), set())
        # an expired exception does not apply, so it cannot break the budget
        expired = self.EXC.replace("2027-01-15", "2026-12-01") + "daily_mean = 60\n"
        self.assertEqual(self.codes(expired), {"backtest_exception_expired"})
        # a stale exception applies to nothing, so its mean cannot break the budget
        stale = self.EXC.replace("9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a41", "x").replace("9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40", "9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a41") + "daily_mean = 60\n"
        self.assertEqual(self.codes(stale), {"backtest_exception_stale"})
        # a peak override under the bundled mean
        self.assertEqual(self.codes('[[overrides]]\nname = "p"\nconditions = { severity = ["High"] }\ndaily_peak = 3\n'),
                         {"backtest_peak_below_mean"})


# --- resolution fixtures ------------------------------------------------------------------------


def load_resolution(path: Path) -> tuple[dict[str, Any], datetime.date, list[dict[str, Any]]]:
    data = tomllib.loads(_read(path))
    if "config_file" in data:
        config = tomllib.loads(_read((path.parent / data["config_file"]).resolve()))
    else:
        config = data["config"]
    return config, data.get("today", TODAY), data["case"]


class ResolutionTests(unittest.TestCase):
    def test_fixtures_exist(self) -> None:
        self.assertGreaterEqual(len(_fixtures("resolution")), 10)

    def test_resolution_files_are_valid_configurations(self) -> None:
        for path in _fixtures("resolution"):
            with self.subTest(path.name):
                config, today, _ = load_resolution(path)
                self.assertEqual(self.errors(config, today), [])

    def errors(self, config: dict[str, Any], today: datetime.date) -> list[tuple[str, str]]:
        text = _dump_toml(config)
        return [f for f in validate_backtest(text, CAT, today) if CODES[f[0]] == "error"]

    def test_cases(self) -> None:
        total = 0
        for path in _fixtures("resolution"):
            config, today, cases = load_resolution(path)
            for case in cases:
                with self.subTest(f"{path.name}: {case['name']}"):
                    total += 1
                    rule = CAT.rules[case["rule"]]
                    self.assertEqual(case["platform"], rule["platform"])
                    self.assertIn(case["tenant"], rule["tenants"])
                    values, sources, notes = resolve_budget(config, rule, case["tenant"], today)
                    expect = case["expect"]
                    for key in BUDGET_KEYS:
                        self.assertEqual(values[key], expect.get(key), key)
                    self.assertEqual(sources, expect["from"])
                    self.assertEqual(notes, expect["notes"])
                    self.assertEqual(level_if_over(values, case.get("fidelity")), expect["level_if_over"])
        self.assertGreaterEqual(total, 30)

    def test_every_source_kind_is_exercised(self) -> None:
        seen: set[str] = set()
        for path in _fixtures("resolution"):
            for case in load_resolution(path)[2]:
                seen |= {s.split(" ")[0] if s.startswith(("override", "exception")) else s for s in case["expect"]["from"].values()}
        self.assertEqual(seen, {"[budget]", "override", "exception", "as breach"})

    def test_resolution_ignores_file_and_rule_order(self) -> None:
        # the budget depends on the configuration, the rule and the tenant only
        config, today, cases = load_resolution(FIXTURES / "resolution" / "complete_file.toml")
        for case in reversed(cases):
            rule = CAT.rules[case["rule"]]
            first = resolve_budget(config, rule, case["tenant"], today)
            second = resolve_budget(config, rule, case["tenant"], today)
            self.assertEqual(first, second)

    def test_bundled_default_resolves_to_the_documented_budget(self) -> None:
        values, sources, notes = resolve_budget({}, CAT.rules["9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"], "sentinel-prod")
        self.assertEqual(values, {"daily_mean": 5, "daily_peak": 25, "max_increase": None, "breach": "warning",
                                  "unmeasured": "warning", "estimated_breach": "warning", "grandfather": True})
        self.assertEqual(notes, [])
        self.assertEqual(sources["unmeasured"], AS_BREACH)


def _dump_toml(config: dict[str, Any]) -> str:
    """A small TOML writer for the configuration shapes of backtest.toml (tables, arrays of tables, scalars, lists)."""
    def scalar(x: Any) -> str:
        if isinstance(x, bool):
            return "true" if x else "false"
        if isinstance(x, datetime.date):
            return x.isoformat()
        if isinstance(x, str):
            return '"' + x.replace("\\", "\\\\").replace('"', '\\"') + '"'
        if isinstance(x, list):
            return "[" + ", ".join(scalar(i) for i in x) + "]"
        if isinstance(x, dict):
            return "{ " + ", ".join(f"{k} = {scalar(v)}" for k, v in x.items()) + " }"
        return repr(x)

    out: list[str] = []
    for table, body in config.items():
        if isinstance(body, list):
            for entry in body:
                out.append(f"[[{table}]]")
                out += [f"{k} = {scalar(v)}" for k, v in entry.items()]
        else:
            out.append(f"[{table}]")
            out += [f"{k} = {scalar(v)}" for k, v in body.items()]
    return "\n".join(out) + "\n"


# --- status fixtures ----------------------------------------------------------------------------


def run_status_case(case: dict[str, Any], budgets: dict[str, dict[str, Any]]) -> tuple[str, str]:
    without = budgets[case["budget_without_exception"]] if "budget_without_exception" in case else None
    return status_and_level(case["result"], budgets[case["budget"]], without)


class StatusTests(unittest.TestCase):
    def test_fixtures_exist(self) -> None:
        self.assertGreaterEqual(len(_fixtures("status")), 4)

    def test_cases(self) -> None:
        total = 0
        for path in _fixtures("status"):
            data = tomllib.loads(_read(path))
            for case in data["case"]:
                with self.subTest(f"{path.name}: {case['name']}"):
                    total += 1
                    self.assertEqual(run_status_case(case, data["budgets"]), (case["expect"]["status"], case["expect"]["level"]))
        self.assertGreaterEqual(total, 50)

    def test_fixtures_cover_every_status(self) -> None:
        seen = {c["expect"]["status"] for p in _fixtures("status") for c in tomllib.loads(_read(p))["case"]}
        self.assertEqual(seen, set(STATUSES))

    def test_budgets_in_fixtures_are_resolved(self) -> None:
        for path in _fixtures("status"):
            for name, budget in tomllib.loads(_read(path))["budgets"].items():
                with self.subTest(f"{path.name}: {name}"):
                    self.assertLessEqual(set(budget), set(BUDGET_KEYS))
                    self.assertTrue({"daily_mean", "daily_peak", "breach", "unmeasured", "estimated_breach", "grandfather"} <= set(budget))
                    self.assertLessEqual(LEVELS.index(budget["estimated_breach"]), LEVELS.index(budget["breach"]))
                    self.assertGreaterEqual(budget["daily_peak"], budget["daily_mean"])

    def test_bundled_budget_never_reaches_error(self) -> None:
        """6.1: with the bundled configuration no status is at `error`; swept over a grid of results."""
        bundled, _, _ = resolve_budget({}, CAT.rules["9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"], "sentinel-prod")
        loose = dict(bundled, daily_mean=60, daily_peak=150)
        statuses: set[str] = set()
        grid = itertools.product(
            (None, "unchanged", "retired"), (False, True), (False, True), (None, "native", "estimated"), (False, True),
            (0, 3, 10, 41.2), (0, 9, 30, 97), (2, 14), ([], ["truncated"]), (0, 5),
            (None, {"daily_mean": 3, "daily_peak": 9}, {"daily_mean": 50, "daily_peak": 99}), (False, True),
        )
        for (reason, unreachable, unsupported, fidelity, deactivate, mean, peak, days, lower, events, base, excepted) in grid:
            if peak < mean:
                continue
            result: dict[str, Any] = {
                "reason": reason, "unreachable": unreachable, "unsupported": unsupported, "fidelity": fidelity,
                "would_deactivate": deactivate, "daily_mean": mean, "daily_peak": peak, "effective_days": days,
                "lower_bound": lower, "source_events": events,
            }
            if base:
                result["base"] = base
            if excepted:
                result["exception"] = "DET-1"
            budget, without = (loose, bundled) if excepted else (bundled, None)
            status, level = status_and_level(result, budget, without)
            statuses.add(status)
            self.assertIn(level, LEVELS)
            self.assertNotEqual(level, "error", (status, result))
        self.assertEqual(statuses, set(STATUSES))

    def test_breach_error_turns_the_gate_on(self) -> None:
        """6.1: with breach = "error" over, would_deactivate, incomplete and unreachable fail."""
        gate, _, _ = resolve_budget({"budget": {"breach": "error"}}, CAT.rules["9f3c2a1e-0d4b-4c6e-8a2f-1b7d5e3c9a40"], "sentinel-prod")
        base = {"fidelity": "replayed", "daily_mean": 1, "daily_peak": 5}
        results = {
            "over": dict(base, daily_mean=41.2, daily_peak=97),
            "would_deactivate": dict(base, would_deactivate=True),
            "incomplete": dict(base, lower_bound=["partial"]),
            "unreachable": {"unreachable": True},
        }
        for expected, result in results.items():
            with self.subTest(expected):
                self.assertEqual(status_and_level(result, gate), (expected, "error"))
        for ok in (dict(base), dict(base, source_events=0), {"unsupported": True}, {"reason": "unchanged"}):
            with self.subTest(ok):
                self.assertNotEqual(status_and_level(ok, gate)[1], "error")

    def test_a_base_without_counts_is_no_base(self) -> None:
        budget = dict(BUNDLED_BUDGET, max_increase=2)
        head = {"fidelity": "replayed", "daily_mean": 4, "daily_peak": 10}
        for base in ({"unreachable": True, "daily_mean": 0, "daily_peak": 0},
                     {"unsupported": True, "daily_mean": 0, "daily_peak": 0},
                     {"fidelity": None, "daily_mean": 0, "daily_peak": 0}):
            with self.subTest(base):
                self.assertEqual(status_and_level(dict(head, base=base), budget), ("within", "off"))
        # a lower-bound base still feeds max_increase: the rise can only be overstated
        lower = {"fidelity": "replayed", "lower_bound": ["truncated"], "daily_mean": 1, "daily_peak": 3}
        self.assertEqual(status_and_level(dict(head, base=lower), budget), ("over", "warning"))
        # ... but grandfathers nothing
        over_head = {"fidelity": "replayed", "daily_mean": 9, "daily_peak": 30}
        over_lower = dict(lower, daily_mean=12, daily_peak=40)
        self.assertEqual(status_and_level(dict(over_head, base=over_lower), BUNDLED_BUDGET), ("over", "warning"))
        self.assertEqual(status_and_level(dict(over_head, base=dict(over_lower, lower_bound=[])), BUNDLED_BUDGET),
                         ("grandfathered", "warning"))

    def test_exit_codes(self) -> None:
        self.assertEqual(exit_code([("within", "off"), ("over", "warning")]), 0)
        self.assertEqual(exit_code([]), 0)
        self.assertEqual(exit_code([("over", "error")]), 1)
        self.assertEqual(exit_code([("over", "error"), ("unreachable", "error")]), 1)
        self.assertEqual(exit_code([("unreachable", "error"), ("within", "off")]), 1)
        self.assertEqual(exit_code([("unreachable", "error")], config_error=True), 2)
        self.assertEqual(exit_code([], config_error=True), 2)


# --- the RFC's tables ---------------------------------------------------------------------------


class RfcTextTests(unittest.TestCase):
    def test_code_table_is_the_set_the_validator_emits(self) -> None:
        rows = rfc_code_rows(_read(RFC))
        self.assertEqual(len(rows), len({code for code, _ in rows}))
        self.assertEqual(dict(rows), CODES)

    def test_status_table_is_the_status_set(self) -> None:
        rows = rfc_status_rows(_read(RFC))
        self.assertEqual([name for name, _ in rows], STATUSES)  # one row each, in priority order

    def test_status_levels_match_the_table(self) -> None:
        levels = dict(rfc_status_rows(_read(RFC)))
        self.assertEqual(levels["skipped"], "`off`")
        self.assertEqual(levels["unreachable"], "`unmeasured`")
        self.assertEqual(levels["unsupported"], "`info`")
        self.assertEqual(levels["would_deactivate"], "`breach` (`estimated_breach` when `estimated`), but never below `warning`")
        self.assertEqual(levels["excepted"], "`info`")
        self.assertEqual(levels["grandfathered"], "its level as `over`, but never above `warning`")
        self.assertEqual(levels["over"], "`breach`; `estimated_breach` when the result is `estimated` and not a lower bound")
        self.assertEqual(levels["incomplete"], "`unmeasured`")
        self.assertEqual(levels["no_data"], "`warning`, or `breach` when that is lower")
        self.assertEqual(levels["within"], "`off`")

    def test_levels_are_the_documented_ones(self) -> None:
        text = _read(RFC)
        self.assertIn("Levels are ordered `off` < `info` < `warning` < `error`", text)
        self.assertIn('A level is `"error"`, `"warning"`, `"info"` or `"off"`, ordered `off` < `info` < `warning` < `error`.', " ".join(text.split()))

    def test_exit_code_rows(self) -> None:
        rows = re.findall(r"^\| ([0-3]) \| (.+?) \|$", _between(_read(RFC), "#### 6.2 Exit codes", "A tenant whose credential"), re.M)
        self.assertEqual([code for code, _ in rows], ["0", "1", "2"])

    def test_example_block_is_the_complete_fixture(self) -> None:
        text = _read(RFC)
        block = re.search(r"```toml\n(\[backtest\]\nwindow.*?)```", text, re.S)
        self.assertIsNotNone(block)
        assert block is not None
        fixture = _read(FIXTURES / "valid" / "complete.toml")
        self.assertEqual(tomllib.loads(block.group(1)), tomllib.loads(fixture))
        self.assertEqual(block.group(1), fixture)

    def test_minimal_example_is_the_minimal_fixture(self) -> None:
        text = _read(RFC)
        block = re.search(r"```toml\n(\[budget\]\nbreach = \"error\"\n)```", text)
        self.assertIsNotNone(block)
        assert block is not None
        self.assertEqual(tomllib.loads(block.group(1)), tomllib.loads(_read(FIXTURES / "valid" / "minimal.toml")))

    def test_key_tables_are_the_validators(self) -> None:
        self.assertEqual(rfc_key_table("backtest"), BACKTEST_KEYS)
        self.assertEqual(rfc_key_table("budget"), set(BUDGET_KEYS))
        self.assertEqual(rfc_key_table("overrides") - {"budget"}, {"name", "conditions"})
        self.assertEqual(rfc_key_table("conditions"), CONDITION_KEYS)
        self.assertEqual(rfc_key_table("exceptions"), {"name", "rule", "tenants", "reason", "owner", "expires"})

    def test_every_key_of_the_complete_file_is_in_the_tables(self) -> None:
        doc = tomllib.loads(_read(FIXTURES / "valid" / "complete.toml"))
        self.assertEqual(set(doc), TOP_KEYS)
        self.assertLessEqual(set(doc["backtest"]), rfc_key_table("backtest"))
        self.assertLessEqual(set(doc["budget"]), rfc_key_table("budget"))
        for entry in doc["overrides"]:
            self.assertLessEqual(set(entry), rfc_key_table("overrides") | rfc_key_table("budget") | {"name", "conditions"})
            self.assertLessEqual(set(entry["conditions"]), rfc_key_table("conditions"))
        for entry in doc["exceptions"]:
            self.assertLessEqual(set(entry), rfc_key_table("exceptions") | rfc_key_table("budget"))

    def test_complete_file_sets_every_key(self) -> None:
        doc = tomllib.loads(_read(FIXTURES / "valid" / "complete.toml"))
        self.assertEqual(set(doc["backtest"]), rfc_key_table("backtest"))
        # `unmeasured` is left to its default in the complete file (4.4), so the line is commented out
        self.assertEqual(set(doc["budget"]), rfc_key_table("budget") - {"unmeasured"})
        self.assertEqual(set(doc["exceptions"][0]), rfc_key_table("exceptions") | {"daily_mean", "daily_peak"})

    def test_bundled_defaults_are_the_tables_defaults(self) -> None:
        text = _read(RFC)
        for key, default in (("daily_mean", "`5`"), ("daily_peak", "`25`"), ("breach", '`"warning"`'), ("grandfather", "`true`")):
            self.assertRegex(text, rf"\| `{key}` \|[^\n]*\| {re.escape(default)} \|")
        for key, default in BUNDLED_BACKTEST.items():
            self.assertIn(f"| `{key}` |", text)
            self.assertRegex(text, rf"\| `{key}` \|[^\n]*\| `{re.escape(str(default) if isinstance(default, int) else chr(34) + default + chr(34))}` \|")

    def test_catalogue_is_consistent(self) -> None:
        self.assertEqual(len(CAT.platforms), 3)
        self.assertEqual(len(CAT.tenants), 5)
        for rule in CAT.rules.values():
            self.assertIn(rule["severity"], SEVERITIES)
            self.assertIn(rule["status"], CAT.statuses)
            self.assertIn(rule["platform"], CAT.platforms)
            self.assertTrue(set(rule["tenants"]) <= set(CAT.platforms[rule["platform"]]))
            self.assertTrue(_is_uuid(rule["uuid"]))


class SpecTests(unittest.TestCase):
    def test_complete_block_is_the_complete_fixture(self) -> None:
        block = re.search(r"```toml\n(\[backtest\]\nwindow.*?)```", _read(SPEC), re.S)
        assert block is not None
        self.assertEqual(block.group(1), _read(FIXTURES / "valid" / "complete.toml"))

    def test_key_tables_match_the_rfc(self) -> None:
        for name in ("backtest", "budget", "overrides", "conditions", "exceptions"):
            self.assertEqual(rfc_key_table(name, SPEC), rfc_key_table(name), name)

    def test_no_link_inside_a_code_block(self) -> None:
        for block in re.findall(r"```.*?```", _read(SPEC), re.S):
            self.assertNotRegex(block, r"\]\(#")

    def test_spec_header(self) -> None:
        text = _read(SPEC)
        for line in ("spec: backtest", "schema_id: backtest.policy::1.0"):
            self.assertIn(line, text)

    def test_code_table_matches_the_rfc(self) -> None:
        self.assertEqual(_spec_code_rows(_read(SPEC)), _spec_code_rows(_read(RFC)))
        self.assertEqual(dict(_spec_code_rows(_read(SPEC))), CODES)

    def test_every_code_is_in_the_spec(self) -> None:
        text = _read(SPEC)
        for code in CODES:
            self.assertIn(f"`{code}`", text, code)

    def test_status_table_matches_the_rfc(self) -> None:
        spec_rows = _spec_status_rows(_read(SPEC))
        self.assertEqual([name for name, _ in spec_rows], STATUSES)
        self.assertEqual(spec_rows, rfc_status_rows(_read(RFC)))

    def test_fixture_layout_stated(self) -> None:
        text = _read(SPEC)
        for part in ("fixtures/backtest/valid", "fixtures/backtest/invalid", "fixtures/backtest/resolution"):
            self.assertIn(part, text)


def _spec_code_rows(text: str) -> list[tuple[str, str]]:
    """(code, level) of every table row of a document whose first cell is a backtest_ code."""
    return [(r[0].strip("`"), r[1]) for r in _rows(text) if r[0].startswith("`backtest_") and r[1] in ("error", "warning")]


def _spec_status_rows(text: str) -> list[tuple[str, str]]:
    """(status, last cell) of the rows whose first cell is a status name, in document order."""
    return [(r[0].strip("`"), r[-1]) for r in _rows(text) if r[0].strip("`") in STATUSES and len(r) >= 3]


if __name__ == "__main__":
    unittest.main()
