#!/usr/bin/env python3
"""Consistency tests for RFC 0024 (drift detection) and specs/drift.md.

The policy validator below is a reference reading of the rules of the drift
policy (specs/drift.md, "The drift policy"). It is not the opentide
implementation.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RFC = ROOT / "rfcs" / "0024-drift-detection.md"
SPEC = ROOT / "specs" / "drift.md"
FIXTURES = ROOT / "fixtures" / "drift"

DIRECTIONS = {"report", "tenant", "repository"}
KINDS = {
    "rule": {"tenant", "repository"},
    "sysdig_falco_definition": {"tenant", "repository"},
    "sysdig_policy_membership": {"tenant", "repository"},
    "sysdig_policy_name": {"repository"},
    # drift 1.15: Splunk search macros (splunk-macros-1.0, RFC 0033).
    "splunk_search_macro": {"tenant", "repository"},
}
TOP_KEYS = {"default", "inflight_max_age", "policy"}
# drift 1.7: `platform` is a registry identifier (the built-in ones here; an
# implementation adds its plugins), and a kind of one platform narrows only to it.
PLATFORMS = {
    "sentinel", "microsoft_defender", "splunk", "sentinel_one", "crowdstrike", "harfanglab", "carbon_black_cloud",
    "elastic", "sysdig", "bitdefender", "graylog", "exabeam", "google_secops", "datadog",
}
KIND_PLATFORM = {"sysdig_falco_definition": "sysdig", "sysdig_policy_membership": "sysdig", "sysdig_policy_name": "sysdig",
                 "splunk_search_macro": "splunk"}
POLICY_KEYS = {"kind", "platform", "tenant", "fields", "direction"}
STATES = ["in_sync", "inflight", "drifted", "missing", "lingering", "not_deployed", "unreadable", "not_reached", "unsupported"]
CODES = ["drift_found", "drift_incomplete", "drift_policy_invalid", "drift_unresolved", "drift_fix_failed", "drift_fix_invalid", "planned"]
DIFF_KINDS = {"changed", "missing", "added"}
# drift 1.6: every platform with a read-back, and the Sysdig kinds, has a fixture directory.
READBACK_DIRS = [
    "bitdefender", "carbon_black_cloud", "crowdstrike", "datadog", "elastic", "exabeam", "google_secops", "graylog",
    "harfanglab", "microsoft_defender", "sentinel", "sentinel_one", "splunk", "sysdig", "sysdig_falco_definition",
    "sysdig_policy_membership", "sysdig_policy_name", "splunk_search_macro",
]


class PolicyError(Exception):
    code = "drift_policy_invalid"


def _specificity(rule: dict[str, Any]) -> int:
    if "fields" in rule:
        return 4
    if "tenant" in rule:
        return 3
    if "platform" in rule:
        return 2
    return 1


def parse_path(text: str) -> list[tuple[str, str]]:
    """A path or pattern as segments: ("key", name) or ("index", n|"[]").

    Keys are joined by `.`; `\\` escapes `.`, `[`, `]`, `*` and `\\` in a key;
    `[n]` or `[]` follows a list (specs/drift.md, "Paths"). Raises ValueError.
    """
    segments: list[tuple[str, str]] = []
    i, n = 0, len(text)
    expect_key = True
    while i < n:
        if text[i] == "[":
            end = text.find("]", i)
            if end < 0 or not segments:
                raise ValueError(f"bad index in {text!r}")
            inner = text[i + 1 : end]
            if inner != "" and not inner.isdigit():
                raise ValueError(f"bad index in {text!r}")
            segments.append(("index", inner or "[]"))
            i = end + 1
            expect_key = False
            continue
        if not expect_key:
            if text[i] != ".":
                raise ValueError(f"expected '.' in {text!r}")
            i += 1
        key = []
        while i < n and text[i] not in ".[":
            if text[i] == "\\" and i + 1 < n and text[i + 1] == "e":
                # drift 1.2: `\e` is the empty key, valid only as a whole key.
                if key or (i + 2 < n and text[i + 2] not in ".["):
                    raise ValueError(f"bad empty key in {text!r}")
                key.append("\\e")
                i += 2
                continue
            if text[i] == "\\":
                if i + 1 >= n or text[i + 1] not in ".[]*\\":
                    raise ValueError(f"bad escape in {text!r}")
                key.append("\\" + text[i + 1])
                i += 2
            elif text[i] == "]":
                raise ValueError(f"unescaped ']' in {text!r}")
            else:
                key.append(text[i])
                i += 1
        if not key:
            raise ValueError(f"empty key in {text!r}")
        segments.append(("key", "".join(key)))
        expect_key = False
    if not segments:
        raise ValueError("empty path")
    return segments


def _segment_compatible(a: tuple[str, str], b: tuple[str, str]) -> bool:
    if a[0] != b[0]:
        return False
    if a[0] == "index":
        return a[1] == "[]" or b[1] == "[]" or a[1] == b[1]
    return a[1] == "*" or b[1] == "*" or a[1] == b[1]


def patterns_overlap(a: str, b: str) -> bool:
    """Whether two patterns both cover some path: one is compatible with a
    prefix of the other, segment by segment."""
    sa, sb = parse_path(a), parse_path(b)
    short, long_ = (sa, sb) if len(sa) <= len(sb) else (sb, sa)
    return all(_segment_compatible(x, y) for x, y in zip(short, long_))


def _may_match_same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether two rules of one specificity can match one difference."""
    if a["kind"] != b["kind"]:
        return False
    for key in ("platform", "tenant"):
        if key in a and key in b and a[key] != b[key]:
            return False
    if "fields" in a and "fields" in b:
        return any(patterns_overlap(x, y) for x in a["fields"] for y in b["fields"])
    return True


def validate_policy(text: str) -> None:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"unreadable: {exc}") from exc
    unknown = set(doc) - TOP_KEYS
    if unknown:
        raise PolicyError(f"unknown key {sorted(unknown)}")
    if "default" in doc and doc["default"] not in DIRECTIONS:
        raise PolicyError("bad default")
    age = doc.get("inflight_max_age", 14)
    if isinstance(age, bool) or not isinstance(age, int) or age < 1:
        raise PolicyError("bad inflight_max_age")
    rules = doc.get("policy", [])
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise PolicyError("policy must be an array of tables")
    for rule in rules:
        unknown = set(rule) - POLICY_KEYS
        if unknown:
            raise PolicyError(f"unknown key {sorted(unknown)}")
        if "kind" not in rule:
            raise PolicyError("missing kind")
        if rule["kind"] not in KINDS:
            raise PolicyError("unknown kind")
        if rule.get("direction") not in DIRECTIONS:
            raise PolicyError("bad direction")
        for key in ("platform", "tenant"):
            if key in rule and (not isinstance(rule[key], str) or not rule[key]):
                raise PolicyError(f"bad {key}")
        if "platform" in rule and rule["platform"] not in PLATFORMS:
            raise PolicyError("unknown platform")
        if "platform" in rule and KIND_PLATFORM.get(rule["kind"], rule["platform"]) != rule["platform"]:
            raise PolicyError("kind not on platform")
        if "fields" in rule and (
            not isinstance(rule["fields"], list) or not rule["fields"] or not all(isinstance(f, str) for f in rule["fields"])
        ):
            raise PolicyError("bad fields")
        for pattern in rule.get("fields", []):
            try:
                parse_path(pattern)
            except ValueError as exc:
                raise PolicyError(f"bad field pattern: {exc}") from exc
        if rule["direction"] != "report" and rule["direction"] not in KINDS[rule["kind"]]:
            raise PolicyError("kind does not support the direction")
    for i, a in enumerate(rules):
        for b in rules[i + 1 :]:
            if _specificity(a) == _specificity(b) and _may_match_same(a, b):
                raise PolicyError("same specificity")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class PolicyFixtureTests(unittest.TestCase):
    def test_fixtures_exist(self) -> None:
        valid = sorted((FIXTURES / "policy" / "valid").glob("*.toml"))
        invalid = sorted((FIXTURES / "policy" / "invalid").glob("*.toml"))
        self.assertGreaterEqual(len(valid), 2)
        self.assertGreaterEqual(len(invalid), 5)

    def test_valid_policies_pass(self) -> None:
        for path in sorted((FIXTURES / "policy" / "valid").glob("*.toml")):
            with self.subTest(path.name):
                validate_policy(_read(path))

    def test_invalid_policies_fail_with_their_code(self) -> None:
        for path in sorted((FIXTURES / "policy" / "invalid").glob("*.toml")):
            with self.subTest(path.name):
                text = _read(path)
                match = re.match(r"# expect: (\w+)\n", text)
                self.assertIsNotNone(match, "first line must be '# expect: <code>'")
                with self.assertRaises(PolicyError) as ctx:
                    validate_policy(text)
                self.assertEqual(ctx.exception.code, match.group(1))

    def test_rfc_example_is_the_spec_example(self) -> None:
        example = _read(FIXTURES / "policy" / "valid" / "rfc-example.toml")
        for text in (_read(SPEC), _read(RFC)):
            block = re.search(r"```toml\n(default = \"report\".*?)```", text, re.S)
            self.assertIsNotNone(block)
            self.assertEqual(tomllib.loads(block.group(1)), tomllib.loads(example))

    def test_policy_cases(self) -> None:
        ok = 'default = "tenant"\n[[policy]]\nkind = "rule"\nplatform = "sentinel"\ndirection = "tenant"\n[[policy]]\nkind = "rule"\nplatform = "splunk"\ndirection = "repository"\n'
        validate_policy(ok)  # same specificity, disjoint platforms
        with self.assertRaises(PolicyError):
            validate_policy('[[policy]]\nkind = "rule"\nfields = ["a"]\ndirection = "tenant"\n[[policy]]\nkind = "rule"\nfields = ["a", "b"]\ndirection = "repository"\n')
        with self.assertRaises(PolicyError):
            validate_policy("not toml [")

    def test_overlap_is_static_and_covers_prefixes_and_wildcards(self) -> None:
        def two(f1: str, f2: str, extra1: str = "", extra2: str = "") -> str:
            return (f'[[policy]]\nkind = "rule"\n{extra1}fields = ["{f1}"]\ndirection = "tenant"\n'
                    f'[[policy]]\nkind = "rule"\n{extra2}fields = ["{f2}"]\ndirection = "repository"\n')
        for f1, f2 in (("items[]", "items[0]"), ("a.*", "a.b"), ("queries", "queries[0].query"), ("a.b", "a.b")):
            with self.subTest((f1, f2)), self.assertRaises(PolicyError):
                validate_policy(two(f1, f2))
        # a platform unset on one side overlaps a set one
        with self.assertRaises(PolicyError):
            validate_policy(two("x", "x", 'platform = "splunk"\n'))
        for f1, f2 in (("items[0]", "items[1]"), ("a.b", "a.c"), ("a.b", "c"), ("a\\\\.b", "a.b")):
            with self.subTest((f1, f2)):
                validate_policy(two(f1, f2))
        validate_policy(two("x", "x", 'tenant = "t1"\n', 'tenant = "t2"\n'))

    def test_paths(self) -> None:
        self.assertEqual(parse_path("queries[0].query"), [("key", "queries"), ("index", "0"), ("key", "query")])
        self.assertEqual(parse_path("a\\.b.c"), [("key", "a\\.b"), ("key", "c")])
        self.assertEqual(parse_path("tags[]"), [("key", "tags"), ("index", "[]")])
        # drift 1.2: the empty key is `\e`, only as a whole key; `e` itself needs no escape.
        self.assertEqual(parse_path("a.\\e.b"), [("key", "a"), ("key", "\\e"), ("key", "b")])
        self.assertEqual(parse_path("\\e[0]"), [("key", "\\e"), ("index", "0")])
        self.assertEqual(parse_path("e.a"), [("key", "e"), ("key", "a")])
        for bad in ("", ".a", "a..b", "[0]", "a[x]", "a\\q", "a]b", "a\\e", "\\ea", "x.\\eb"):
            with self.subTest(bad), self.assertRaises(ValueError):
                parse_path(bad)


class SpecTextTests(unittest.TestCase):
    def test_rfc_is_accepted(self) -> None:
        text = _read(RFC)
        self.assertIn("**Status:** accepted", text)
        self.assertIn("**Accepted:** 2026-12-13", text)

    def test_spec_header(self) -> None:
        text = _read(SPEC)
        for line in ('spec: drift', 'version: "1.24"', "schema_id: drift.policy::1.0", "status: normative"):
            self.assertIn(line, text)

    def test_allow_drift_exits_zero_without_a_failure(self) -> None:
        """drift 1.1: the envelope carries `failure` exactly when the exit code is not 0."""
        text = _read(SPEC)
        self.assertIn("exits 0, with status `issues` and `failure` null", text)
        self.assertNotIn("`failure.code` `drift_found`, when every expectation", text)

    def test_verdict_does_not_need_a_deploy_read(self) -> None:
        """drift 1.3: a deploy that writes without reading leaves its platform comparable."""
        text = _read(SPEC)
        self.assertIn("#### The unchanged check", text)
        self.assertIn("A platform's deploy not reading before it writes MUST NOT make its rules `unsupported`", text)
        self.assertIn("A deploy that skips a write it finds unchanged MUST decide with the same function", text)
        self.assertNotIn("Every built-in deploy already reads a rule before writing it", text)
        self.assertNotIn("would send it nothing", text)
        self.assertNotIn("YARA by name", text)

    def test_review_fixes_of_1_3(self) -> None:
        """drift 1.3, from the independent review: each defect stays fixed."""
        text = _read(SPEC)
        for phrase in (
            "the tenant holds what the repository defines for it",
            "even where the update sets only the members it sends and so cannot clear it",
            "A deploy defect does not hide drift",
            "An action that disables expects what that platform's disable leaves",
            "no policy of `recorded` ∪ `desired`",
            "A placeholder inside a string",
            "A held `autoDisabled: true` (Exabeam) or `status: autoDisabled` (Defender) MUST be rejected unless the rule is expected disabled",
            "A credential is unset or refused (`401`, `403`)",
            "when no object is `unreadable` or `not_reached`",
            "423 in sync, 8 not compared",
            "`result: excluded`",
            "`ci_cannot_create`",
            "compiled/<name>.json",
            "MUST be stated in its platform spec",
            "unless the platform spec leaves that member to the tenant when the block omits it",
            "a disable the platform carries out by deleting",
            "which is reported and counted but is not drift found",
            "It is drift, not a deploy defect",
            "Every other case uses `compiled.json`",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("  | `rule` | the query or condition, `enabled`, severity |", text)
        self.assertNotIn('fields = ["disabled"]', text)
        self.assertNotIn("| `not_deployed` | deploy creates it |", text)
        self.assertNotIn("exactly when the next deploy would change nothing", text)
        self.assertNotIn("the one the deploy calls where it reads first", text)

    def test_states_codes_and_exit_rows(self) -> None:
        text = _read(SPEC)
        for word in [*STATES, *CODES, "stale_inflight", "inflight_max_age", "output_not_written"]:
            self.assertIn(f"`{word}`", text, word)
        for status in ("`passed`", "`skipped`", "`issues`", "`failed`", "`planned`"):
            self.assertIn(status, text)
        exit_rows = re.findall(r"^\| ([012]) \| `(\w+)` \| (`[\w*]+`)?", text, re.M)
        self.assertGreaterEqual(len(exit_rows), 12)
        rfc_rows = re.findall(r"^\| ([012]) \| `(\w+)` \| (`[\w*]+`)?", _read(RFC), re.M)
        for row in set(rfc_rows):
            self.assertIn(row, set(exit_rows), row)

    def test_failure_codes_are_in_rfc_tables(self) -> None:
        rfc = _read(RFC)
        for code in CODES:
            self.assertIn(code, rfc)

    def test_object_kinds(self) -> None:
        text = _read(SPEC)
        for kind in KINDS:
            self.assertIn(f"`{kind}`", text)

    def test_readback_requirements_of_1_4(self) -> None:
        """drift 1.4: the verdict and its explanation agree; a 404 is missing only when it identifies the rule."""
        text = _read(SPEC)
        for phrase in (
            "The verdict (the unchanged check) and its explanation MUST agree",
            "on every parity fixture, a rule MUST be `drifted` exactly when at least one difference is listed, and every listed difference MUST make it `drifted`",
            "stays `drifted`, with no difference and the note `no_field_identified`",
            "A read's `404` MUST be `missing` only when the answer identifies the rule",
            "its id in the error body, or an id absent from a filtered list that answered",
            "Any other `404` is the route's: `not_reached` for the rest of the tenant",
            "Uncertain is never `in_sync`",
            "A deletion that archives expects the archived rule",
            "an archived rule is in sync, a live one `lingering`",
            "any held rule is `lingering`",
            "[opentide#3607](https://github.com/opentidehq/opentide/pull/3607)",
            "[opentide#3612](https://github.com/opentidehq/opentide/pull/3612)",
            "[opentide#3610](https://github.com/opentidehq/opentide/issues/3610)",
            "[opentide#3611](https://github.com/opentidehq/opentide/pull/3611)",
            "[opentide#3619](https://github.com/opentidehq/opentide/issues/3619)",
            "| 1.4 | 2026-12-13 |",
        ):
            self.assertIn(phrase, text, phrase)

    def test_platform_readbacks_stated_and_unqualified(self) -> None:
        """drift 1.4: twelve platform specs state a read-back with its Unverified list; every drift capability stays no."""
        for name in ("microsoft-defender", "splunk", "exabeam", "crowdstrike", "harfanglab", "graylog", "carbon-black-cloud", "google-secops", "sentinel", "datadog", "bitdefender"):
            text = _read(ROOT / "specs" / "platforms" / f"{name}-1.0.md")
            self.assertIn("### Drift read-back", text, name)
            if name != "graylog":  # measured on containers since its 1.12
                self.assertIn("**Unverified.**", text, name)
            self.assertIn("synthetic", text, name)
        index = _read(ROOT / "specs" / "platforms" / "index.md")
        self.assertIn("implemented but not qualified", index)
        self.assertIn("no read-back is qualified yet", index)
        self.assertNotIn("lists one difference at the root path", _read(SPEC))
        self.assertNotRegex(index, r"\| `\w+` \|[^\n]*\| yes\*? \| yes[^\n]*\| yes \|")

    def test_nightly_job_one_strategy(self) -> None:
        specs = ROOT / "specs"
        for path in specs.rglob("*.md"):
            self.assertNotIn("OPENTIDE_DRIFT_STRATEGY", _read(path).split("## History")[0].replace("leftover `strategy` input or `OPENTIDE_DRIFT_STRATEGY` variable is not read", ""), path)
        configuration = _read(specs / "configuration.md")
        self.assertIn("`all` is a usage error", configuration)
        workspace = _read(specs / "workspace.md")
        self.assertIn("MUST NOT add, change or delete any file under `.opentide/inflight/`", workspace)
        self.assertIn("| `deploy_staging` |", workspace)
        self.assertIn("`OPENTIDE_DRIFT == \"true\"`", workspace)

    def test_fixture_layout_stated(self) -> None:
        text = _read(SPEC)
        for part in ("fixtures/drift/<platform>/", "compiled.json", "held/<case>.json", "expected/<case>.json"):
            self.assertIn(part, text)

    def test_indexes(self) -> None:
        self.assertIn("| Drift detection | 1.24 | `drift.policy::1.0` | normative | [specs/drift.md](specs/drift.md) |", _read(ROOT / "SPECS.md"))
        changelog = _read(ROOT / "CHANGELOG.md")
        for heading in ("drift 1.0", "workspace 1.12", "configuration 1.2", "deployment 1.9", "deployment 1.10", "deployment-state 1.17", "platforms 1.16", "platforms 1.17", "workspace 1.13", "drift 1.3", "drift 1.4", "drift 1.5", "drift 1.6", "drift 1.7", "drift 1.8, workspace 1.14, configuration 1.4", "drift 1.9", "drift 1.10", "drift 1.11", "drift 1.12", "drift 1.13", "drift 1.14", "drift 1.15", "drift 1.17", "drift 1.18", "drift 1.20", "drift 1.21", "platforms 1.18", "platforms 1.19", "platforms 1.20", "platform-sysdig 1.17", "platform-sentinel 1.4", "platform-datadog 1.4", "platform-bitdefender 1.6"):
            self.assertIn(f"\n## {heading}\n", changelog)
        index = _read(ROOT / "specs" / "platforms" / "index.md")
        self.assertIn("| Drift |", index)
        header = next(line for line in index.splitlines() if line.startswith("| Identifier |") and "| Drift |" in line)
        def cells(line: str) -> list[str]:
            return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]

        column = cells(header).index("Drift")
        rows = [line for line in index.splitlines() if re.match(r"^\| `\w+` \|", line) and len(cells(line)) == len(cells(header))]
        self.assertEqual(len(rows), 14)
        for row in rows:
            self.assertEqual(cells(row)[column], "no", row)  # no read-back has landed yet

    def test_fix_results(self) -> None:
        text = _read(SPEC)
        for result in ("planned", "applied", "failed", "not_expressible", "no_direction", "conflict", "reported", "excluded"):
            self.assertIn(f"`{result}`", text)


_VARIANTS = re.compile(r"^Variants: (`[a-z][a-z0-9_]*`(?:, `[a-z][a-z0-9_]*`)*)\.", re.MULTILINE)


def _readme_variants(platform: Path) -> set[str]:
    """The names a platform README's `Variants:` line lists, as `name`, `name`."""
    lines = _VARIANTS.findall(_read(platform / "README.md"))
    return {name.strip("`") for line in lines for name in line.split(", ")}


def check_readback_fixtures(root: Path, case: unittest.TestCase) -> int:
    """Checks each `<root>/<platform>/` read-back fixture set; returns how many."""
    platforms = [p for p in sorted(root.iterdir()) if p.is_dir() and p.name != "policy"] if root.is_dir() else []
    for platform in platforms:
        with case.subTest(platform.name):
            # drift 1.3: `compiled.json`, plus `compiled/<name>.json` for the cases `cases.json` maps.
            mapping = json.loads(_read(platform / "cases.json")) if (platform / "cases.json").is_file() else {}
            case.assertIsInstance(mapping, dict)
            for name, entry in mapping.items():
                case.assertEqual(set(entry) - {"compiled", "input", "disabled", "expect", "scope"}, set(), name)
                if "compiled" in entry:
                    case.assertIsInstance(json.loads(_read(platform / "compiled" / f"{entry['compiled']}.json")), (dict, list), name)
            cases = sorted((platform / "held").glob("*.json"))
            if any(held.stem not in mapping for held in cases):
                case.assertIsInstance(json.loads(_read(platform / "compiled.json")), (dict, list), "cases without a mapping need compiled.json")
            case.assertTrue(cases, "no held bodies")
            for held in cases:
                json.loads(_read(held))
                expected_path = platform / "expected" / held.name
                case.assertTrue(expected_path.is_file(), f"no expected/{held.name}")
                expected = json.loads(_read(expected_path))
                # drift 1.6: `{state, differences}`; sysdig_policy_membership is an array of findings with a `key` and `notes`.
                findings = expected if isinstance(expected, list) else [expected]
                case.assertTrue(findings, held.name)
                if isinstance(expected, list):
                    case.assertEqual(platform.name, "sysdig_policy_membership", f"{held.name}: only membership is an array")
                for finding in findings:
                    case.assertIsInstance(finding, dict, held.name)
                    required = {"state", "differences"}
                    allowed = required | ({"key", "notes"} if isinstance(expected, list) else set())
                    case.assertTrue(required <= set(finding) <= allowed, f"{held.name}: keys {sorted(finding)}")
                    case.assertIn(finding["state"], STATES, held.name)
                    diffs = finding["differences"]
                    case.assertIsInstance(diffs, list)
                    case.assertEqual(finding["state"] == "drifted", bool(diffs), f"{held.name}: differences non-empty exactly when drifted")
                    for diff in diffs:
                        case.assertIsInstance(diff, dict)
                        case.assertEqual(set(diff) - {"path", "kind", "expected", "observed"}, set(), held.name)
                        parse_path(diff["path"])
                        case.assertIn(diff.get("kind"), DIFF_KINDS)
            for expected_path in (platform / "expected").glob("*.json"):
                case.assertTrue((platform / "held" / expected_path.name).is_file(), f"no held/{expected_path.name}")
            for reverse in sorted((platform / "reverse").glob("*.json")):
                body = json.loads(_read(reverse))
                keys = set(body)
                case.assertTrue({"field", "held"} <= keys, reverse.name)
                case.assertIsInstance(body["field"], str, reverse.name)
                case.assertTrue(body["field"], reverse.name)
                case.assertEqual(len(keys & {"text", "refused"}), 1, f"{reverse.name}: exactly one of text, refused")
                case.assertEqual(keys - {"field", "held", "text", "refused", "index", "variant"}, set(), reverse.name)
                if "text" in body:
                    case.assertIsInstance(body["text"], (str, int), reverse.name)
                    case.assertNotIsInstance(body["text"], bool, reverse.name)
                if "refused" in body:
                    case.assertIsInstance(body["refused"], str, reverse.name)
                    case.assertRegex(body["refused"], r"^[a-z][a-z0-9_]*$", f"{reverse.name}: refused is a snake_case reason_code")
                if "index" in body:
                    case.assertIsInstance(body["index"], list, reverse.name)
                    case.assertTrue(body["index"], f"{reverse.name}: an empty index says nothing")
                    case.assertTrue(all(isinstance(i, int) and not isinstance(i, bool) and i >= 0 for i in body["index"]), reverse.name)
                if "variant" in body:
                    case.assertIsInstance(body["variant"], str, reverse.name)
                    case.assertTrue(body["variant"], reverse.name)
                    case.assertIn(body["variant"], _readme_variants(platform), f"{reverse.name}: README's Variants: line lists it")
            readme = _read(platform / "README.md") if (platform / "README.md").is_file() else ""
            if any((platform / "reverse").glob("*.json")):
                case.assertRegex(readme, r"reverse/` at commit `[0-9a-f]{40}`", "README names the reverse fixtures' commit")
            case.assertIn("synthetic", readme, "README states the fixtures are synthetic")
            case.assertRegex(readme, r"at commit `[0-9a-f]{40}`", "README names the opentide commit")
    return len(platforms)


class ReadbackFixtureTests(unittest.TestCase):
    def test_readback_fixtures(self) -> None:
        check_readback_fixtures(FIXTURES, self)

    def test_reverse_fixtures_are_present(self) -> None:
        count = sum(1 for _ in FIXTURES.glob("*/reverse/*.json"))
        self.assertGreaterEqual(count, 115)

    def test_every_platform_directory_is_present(self) -> None:
        present = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir() and p.name != "policy")
        self.assertEqual(present, sorted(READBACK_DIRS))

    def test_checker_rejects_a_bad_fixture(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            platform = Path(tmp) / "demo"
            (platform / "held").mkdir(parents=True)
            (platform / "expected").mkdir()
            (platform / "compiled.json").write_text('{"enabled": true}')
            (platform / "held" / "disabled.json").write_text('{"enabled": false}')
            good = {"state": "drifted", "differences": [{"path": "enabled", "kind": "changed", "expected": True, "observed": False}]}
            (platform / "expected" / "disabled.json").write_text(json.dumps(good))
            with self.assertRaises(AssertionError):  # no README
                check_readback_fixtures(Path(tmp), unittest.TestCase())
            (platform / "README.md").write_text("synthetic, copied from opentide at commit `" + "a" * 40 + "`")
            self.assertEqual(check_readback_fixtures(Path(tmp), self), 1)
            bad = {"state": "in_sync", "differences": good["differences"]}
            (platform / "expected" / "disabled.json").write_text(json.dumps(bad))
            with self.assertRaises(AssertionError):
                check_readback_fixtures(Path(tmp), unittest.TestCase())
            (platform / "expected" / "disabled.json").write_text(json.dumps(good))
            (platform / "reverse").mkdir()
            reverse = platform / "reverse" / "case.json"
            reverse.write_text(json.dumps({"field": "severity", "held": "5", "text": 5}))
            with self.assertRaises(AssertionError):  # README names no reverse commit
                check_readback_fixtures(Path(tmp), unittest.TestCase())
            (platform / "README.md").write_text(
                "synthetic, copied from opentide at commit `" + "a" * 40 + "`\n"
                "reverse fixtures from `x/reverse/` at commit `" + "b" * 40 + "`; see `state`.\n"
                "Variants: `own`, `other`. In `own` the block sets its own severity.\n"
            )
            self.assertEqual(check_readback_fixtures(Path(tmp), self), 1)
            reverse.write_text(json.dumps({"field": "severity", "held": "5", "text": 5, "variant": "other", "index": [0]}))
            self.assertEqual(check_readback_fixtures(Path(tmp), self), 1)
            reverse.write_text(json.dumps({"field": "severity", "held": "x", "refused": "outside_schema"}))
            self.assertEqual(check_readback_fixtures(Path(tmp), self), 1)
            for wrong in (
                {"field": "severity", "held": "5"},
                {"field": "severity", "held": "5", "text": 5, "refused": "x"},
                {"field": "", "held": "5", "text": 5},
                {"field": 1, "held": "5", "text": 5},
                {"field": "severity", "held": "5", "text": True},
                {"field": "severity", "held": "5", "refused": ""},
                {"field": "severity", "held": "5", "text": 5, "index": []},
                {"field": "severity", "held": "5", "text": 5, "index": [-1]},
                {"field": "severity", "held": "5", "text": 5, "variant": ""},
                {"field": "severity", "held": "5", "text": 5, "variant": "unlisted"},
                {"field": "severity", "held": "5", "text": 5, "variant": "state"},
                {"field": "severity", "held": "5", "refused": "Outside Schema!"},
                {"field": "severity", "held": "5", "refused": "outside-schema"},
                {"field": "severity", "held": "5", "text": 5, "extra": 1},
            ):
                reverse.write_text(json.dumps(wrong))
                with self.assertRaises(AssertionError, msg=json.dumps(wrong)):
                    check_readback_fixtures(Path(tmp), unittest.TestCase())


if __name__ == "__main__":
    unittest.main()
