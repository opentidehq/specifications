#!/usr/bin/env python3
"""Check the exclusion fixtures (specs/exclusions.md) with a reference model of the contract.

Four families, under fixtures/exclusions/:

- ``compiled/<platform>.yaml``: goldens. Each case is a base query (or body part), a list of
  entries and either the compiled result or the code that refuses it. ``compile_platform`` below is
  the reference compiler; a golden that differs from it fails.
- ``requests/<platform>-*.json``: the whole vendor request of a native platform.
- ``cases/{valid,invalid,warning}/*.yaml``: a workspace in one file (``today``, ``base``,
  ``tenants``, ``rules``, ``exclusions_toml``) and the codes it raises. Every ``exclusion_*`` code
  of specs/validation.md has a case named after it.
- ``state/{valid,invalid}/*.json``: applied-exclusion records, against
  schemas/exclusions.state.1.0.schema.json and the rules a JSON Schema cannot express.

The compiler is a model for the fixtures, not an implementation to copy: it checks no query syntax
beyond a balanced ``raw``. The goldens are the contract.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import ipaddress
import json
import re
import tomllib
from itertools import product
from pathlib import Path
from typing import Any

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "exclusions"
STATE_SCHEMA = ROOT / "schemas" / "exclusions.state.1.0.schema.json"

OPERATORS = ("is", "contains", "starts_with", "ends_with", "cidr")
MODES = {
    "sentinel": "inline",
    "microsoft_defender": "inline",
    "splunk": "inline",
    "sentinel_one": "inline",
    "crowdstrike": "inline",
    "carbon_black_cloud": "inline",
    "harfanglab": "inline",
    "elastic": "inline",
    "graylog": "inline",
    "exabeam": "inline",
    "google_secops": "inline",
    "datadog": "inline",
    "sysdig": "native",
    "bitdefender": "unsupported",
}
KQL = ("sentinel", "microsoft_defender")
# Where `raw` is allowed: pipeline stages that keep rows, or an expression of what is removed.
RAW_STAGES = {"sentinel", "microsoft_defender", "splunk", "crowdstrike"}
RAW_EXPRESSION = {"sentinel_one", "carbon_black_cloud", "graylog", "exabeam", "google_secops", "datadog"}

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
FIELD = {
    "kql": re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)*", re.A),
    "spl": re.compile(r"[A-Za-z_][\w.:]*(\{\}[\w.:]*)*", re.A),
    "s1ql": re.compile(r"[A-Za-z_][\w.:-]*(\[\*\][\w.:-]*)*", re.A),
    "cql": re.compile(r"[@#]?[A-Za-z_][\w.]*(\[\d+\][\w.]*)*", re.A),
    "lucene": re.compile(r"[A-Za-z_][\w.@-]*", re.A),
    "esql": re.compile(r"[A-Za-z_@][\w@]*(\.[A-Za-z_@][\w@]*)*", re.A),
    "exabeam": re.compile(r"[A-Za-z_][\w-]*(\.[A-Za-z_][\w-]*)*", re.A),
    "yara-l": re.compile(r"(any )?\$[A-Za-z_]\w*(\.[A-Za-z_]\w*(\[\"[^\"\\]+\"\])?)+", re.A),
    "datadog": re.compile(r"@?[A-Za-z_][\w-]*(\.[\w-]+)*", re.A),
    "sigma": re.compile(r"[A-Za-z_][\w.-]*", re.A),
    "falco": re.compile(r"[A-Za-z]\w*(\.\w+)+(\[[^\s\"'()\[\]]+\])?", re.A),
}
# The sources of sysdig-1.1's registry the fixtures use.
FALCO_SOURCES = {"syscall", "windows", "awscloudtrail"}
FALCO_NETS = {"fd.net", "fd.cnet", "fd.snet", "fd.lnet", "fd.rnet"}
# The numbers a Falco field type holds: Falco keeps only the bits that fit.
FALCO_NUMBERS = {"PORT": (0, 2**16 - 1), "UINT32": (0, 2**32 - 1), "INT64": (-(2**63), 2**63 - 1)}
# The Falco field types the goldens use; an implementation reads them from its field catalogue.
FALCO_TYPES = {
    "container.name": "CHARBUF",
    "container.privileged": "BOOL",
    "container.image.tag": "CHARBUF",
    "ct.user": "CHARBUF",
    "evt.buffer": "BYTEBUF",
    "fd.name": "CHARBUF",
    "fd.sip": "IPADDR",
    "fd.sport": "PORT",
    "fd.types": "LIST",
    "proc.cmdline": "CHARBUF",
    "proc.pid": "INT64",
    "user.uid": "UINT32",
}
# The field types the goldens use on two more platforms; an implementation reads them from its catalogues.
S1QL_TYPES = {"dst.port.number": "number", "event.login.loginIsSuccessful": "boolean"}
EXABEAM_TYPES = {"dest_port": "number", "src_ip": "ip", "user": "string"}
# LogScale's filter functions, less the two it does not negate (`sample` and `array:filter`).
CQL_FILTERS = {
    "array:contains", "array:exists", "array:regex", "cidr", "hashMatch", "in", "match", "matchAsArray",
    "objectArray:exists", "regex", "selfJoinFilter", "test", "text:contains", "text:endsWith", "text:startsWith",
    "wildcard",
}
# The events the goldens use, of the many Falco knows.
FALCO_EVENTS = {"execve", "open", "openat"}


class Refused(Exception):
    """An entry the platform cannot compile, with its code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _operator(condition: dict[str, Any]) -> str:
    return next(key for key in OPERATORS if key in condition)


def _values(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _unsupported(platform: str, why: str) -> Refused:
    return Refused("exclusion_operator_unsupported", f"{platform}: {why}")


def _group(parts: list[str], word: str) -> str:
    return parts[0] if len(parts) == 1 else "(" + f" {word} ".join(parts) + ")"


def _scalar(value: Any) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


def _ipv4_only(platform: str, values: list[str]) -> None:
    if any(ipaddress.ip_network(v).version == 6 for v in values):
        raise _unsupported(platform, "an IPv6 range")


# --- escaping, one function per language -----------------------------------------------------


def _double_quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _single_quoted(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _regex(value: str, extra: str = "") -> str:
    """The value as a literal of a regular expression; `extra` names delimiters to escape too."""
    return "".join("\\" + c if c in r"\.^$|?*+()[]{}" + extra else c for c in value)


def _exabeam_regex(value: str) -> str:
    out = []
    for char in value:
        if char == "\\":
            out.append(r"\x5c")
        elif char == '"':
            out.append(r"\x22")
        else:
            out.append(_regex(char))
    return "".join(out)


def _lucene_regex(value: str) -> str:
    """An anchored Lucene regular expression that matches the value in any case."""
    out = []
    for char in value:
        lower, upper = char.lower(), char.upper()
        if lower != upper:
            if len(lower) != 1 or len(upper) != 1:
                raise _unsupported("graylog", f"{char!r} has no one-letter case pair")
            out.append(f"[{lower}{upper}]")
        elif char.isalnum() or char in " _,;:=%!'`":
            out.append(char)
        else:
            out.append("\\" + char)
    return "".join(out)


def _glob(value: str, special: str) -> str:
    return "".join("\\" + c if c in special else c for c in value)


# --- one condition per language --------------------------------------------------------------


def _kql(field: str, op: str, value: Any) -> str:
    if op == "cidr":
        v4 = [v for v in _values(value) if ipaddress.ip_network(v).version == 4]
        v6 = [v for v in _values(value) if ipaddress.ip_network(v).version == 6]
        parts = []
        for function, ranges in (("ipv4_is_in_any_range", v4), ("ipv6_is_in_any_range", v6)):
            if ranges:
                parts.append(f"coalesce({function}({field}, {', '.join(map(_double_quoted, ranges))}), false)")
        return _group(parts, "or")
    text = f"tostring({field})" if "." in field else field
    strings = [v for v in _values(value) if isinstance(v, str)]
    others = [v for v in _values(value) if not isinstance(v, str)]
    if op == "is":
        parts = []
        if len(strings) > 1:
            parts.append(f"{text} in~ ({', '.join(map(_double_quoted, strings))})")
        elif strings:
            parts.append(f"{text} =~ {_double_quoted(strings[0])}")
        if len(others) > 1:
            parts.append(f"coalesce({field} in ({', '.join(map(_scalar, others))}), false)")
        elif others:
            parts.append(f"coalesce({field} == {_scalar(others[0])}, false)")
        return _group(parts, "or")
    word = {"contains": "contains", "starts_with": "startswith", "ends_with": "endswith"}[op]
    return f"{text} {word} {_double_quoted(value)}"


def _spl(field: str, op: str, value: Any) -> str:
    if op == "cidr":
        _ipv4_only("splunk", _values(value))
        return _group([f'{field}="{v}"' for v in _values(value)], "OR")
    if any(isinstance(v, str) and re.search(r"[*`]", v) for v in _values(value)):
        raise _unsupported("splunk", "a value with `*` or a backtick, which `search` cannot escape")
    if op == "is":
        rendered = [_double_quoted(v) if isinstance(v, str) else _scalar(v) for v in _values(value)]
        return f"{field}={rendered[0]}" if len(rendered) == 1 else f"{field} IN ({', '.join(rendered)})"
    escaped = _double_quoted(value)[1:-1]
    return {"contains": f'{field}="*{escaped}*"', "starts_with": f'{field}="{escaped}*"', "ends_with": f'{field}="*{escaped}"'}[op]


def _s1ql(field: str, op: str, value: Any) -> str:
    # `F = *` is false on an absent field, so the negated group is true whatever the comparison answers.
    return f"{field} = * AND {_s1ql_test(field, op, value)}"


def _s1ql_test(field: str, op: str, value: Any) -> str:
    held = S1QL_TYPES.get(field, "string")
    if op == "cidr":
        _ipv4_only("sentinel_one", _values(value))
        if held != "string":
            raise _unsupported("sentinel_one", f"`cidr` on a {held} field")
        return _group([f"net_ipsubnet({field}, '{v}')" for v in _values(value)], "OR")
    if held != "string" and any(isinstance(v, str) for v in _values(value)):
        raise _unsupported("sentinel_one", f"a string on a {held} field")
    if op == "is":
        strings = [_single_quoted(v) for v in _values(value) if isinstance(v, str)]
        parts = [f"{field} in:anycase ({', '.join(strings)})"] if strings else []
        parts += [f"{field} = {_scalar(v)}" for v in _values(value) if not isinstance(v, str)]
        return _group(parts, "OR")
    return f"{field} {op} {_single_quoted(value)}"


def _cql(field: str, op: str, value: Any) -> str:
    if op == "is":
        parts = [
            f"{field}=/^{_regex(v, '/')}$/i" if isinstance(v, str) else f"{field}={_scalar(v)}"
            for v in _values(value)
        ]
        return _group(parts, "or")
    body = _regex(value, "/")
    return {"contains": f"{field}=/{body}/i", "starts_with": f"{field}=/^{body}/i", "ends_with": f"{field}=/{body}$/i"}[op]


def _exabeam(field: str, op: str, value: Any) -> str:
    held = EXABEAM_TYPES.get(field)
    if op == "cidr":
        _ipv4_only("exabeam", _values(value))
        if held not in (None, "ip"):
            raise _unsupported("exabeam", f"`cidr` on a {held} field")
        return _group([f"{field}:[{v}]" for v in _values(value)], "OR")
    for v in _values(value):
        own = {str: ("string", "ip"), bool: ("boolean",)}.get(type(v), ("number",))
        if held not in (None, *own):
            raise _unsupported("exabeam", f"{v!r} on a {held} field")
    if op == "is":
        parts = [
            f'{field}:RGXi("^{_exabeam_regex(v)}$")' if isinstance(v, str) else f"{field}:{_scalar(v)}"
            for v in _values(value)
        ]
        return _group(parts, "OR")
    body = _exabeam_regex(value)
    pattern = {"contains": body, "starts_with": f"^{body}", "ends_with": f"{body}$"}[op]
    return f'{field}:RGXi("{pattern}")'


def _graylog(field: str, op: str, value: Any) -> str:
    if op == "cidr":
        raise _unsupported("graylog", "`cidr`")
    if field in {"message", "full_message"}:
        raise _unsupported("graylog", f"`{field}` is analysed text")
    parts = []
    for item in _values(value):
        if not isinstance(item, str):
            parts.append(f"{field}:{_scalar(item)}")
            continue
        body = _lucene_regex(item)
        body = {"is": body, "contains": f".*{body}.*", "starts_with": f"{body}.*", "ends_with": f".*{body}"}[op]
        if len(body) > 1000:
            raise _unsupported("graylog", "a value whose regular expression is longer than 1,000 characters")
        parts.append(f"{field}:/{body}/")
    return _group(parts, "OR")


CARBON_BLACK_IPV4 = {"netconn_ipv4", "netconn_local_ipv4", "netconn_remote_ipv4", "netconn_proxy_ipv4"}
CARBON_BLACK_IPV6 = {"netconn_ipv6", "netconn_local_ipv6", "netconn_remote_ipv6", "netconn_proxy_ipv6"}


def _carbon_black(field: str, op: str, value: Any) -> str:
    if op == "cidr":
        values = _values(value)
        family = 4 if field in CARBON_BLACK_IPV4 else 6 if field in CARBON_BLACK_IPV6 else None
        if family is None:
            raise _unsupported("carbon_black_cloud", "`cidr` on a field other than a netconn address")
        if any(ipaddress.ip_network(v).version != family for v in values):
            raise _unsupported("carbon_black_cloud", f"a range of another IP version on `{field}`")
        return _group([f"{field}:{v}" if family == 4 else f'{field}:"{v}"' for v in values], "OR")
    if op != "is" or any(isinstance(v, str) for v in _values(value)):
        raise _unsupported("carbon_black_cloud", "a string comparison")
    return _group([f"{field}:{_scalar(v)}" for v in _values(value)], "OR")


def _datadog(field: str, op: str, value: Any) -> str:
    if op == "cidr":
        if not field.startswith("@"):
            raise Refused("exclusion_field", "datadog: `cidr` needs an @attribute")
        return f"CIDR({field}, {', '.join(_values(value))})"
    parts = []
    for item in _values(value):
        if not isinstance(item, str):
            # A leading `-` negates a term in Datadog's syntax: a negative number is escaped.
            text = _scalar(item)
            parts.append(f"{field}:" + ("\\" + text if text.startswith("-") else text))
            continue
        if item.lower() != item.upper():
            raise _unsupported("datadog", "a value with letters: attributes compare case-sensitively")
        if op == "is":
            parts.append(f"{field}:{_double_quoted(item)}")
            continue
        body = "".join(c if c.isalnum() or c in "._" else "\\" + c for c in item)
        parts.append(f"{field}:" + {"contains": f"*{body}*", "starts_with": f"{body}*", "ends_with": f"*{body}"}[op])
    return _group(parts, "OR")


def _yara_l(field: str, op: str, value: Any) -> str:
    if op == "cidr":
        return _group([f'net.ip_in_range_cidr({field}, "{v}")' for v in _values(value)], "or")
    if op == "is":
        if any(not isinstance(v, str) and not v for v in _values(value)):
            raise _unsupported("google_secops", "0 or false, which a missing field equals")
        parts = [f"{field} = " + (f"{_double_quoted(v)} nocase" if isinstance(v, str) else _scalar(v)) for v in _values(value)]
        return _group(parts, "or")
    return f"strings.{op}(strings.to_lower({field}), {_double_quoted(value.lower())})"


def _esql(field: str, op: str, value: Any) -> str:
    if op == "cidr":
        return f"CIDR_MATCH({field}, {', '.join(map(_double_quoted, _values(value)))})"
    lowered = f"TO_LOWER(TO_STRING({field}))"
    if op == "is":
        strings = [_double_quoted(v.lower()) for v in _values(value) if isinstance(v, str)]
        parts = []
        if len(strings) > 1:
            parts.append(f"{lowered} IN ({', '.join(strings)})")
        elif strings:
            parts.append(f"{lowered} == {strings[0]}")
        parts += [f"{field} == {_scalar(v)}" for v in _values(value) if not isinstance(v, str)]
        return _group(parts, "OR")
    if op == "contains":
        return f"LOCATE({lowered}, {_double_quoted(value.lower())}) > 0"
    return f"{op.upper()}({lowered}, {_double_quoted(value.lower())})"


CONDITION = {
    "sentinel": ("kql", _kql),
    "microsoft_defender": ("kql", _kql),
    "splunk": ("spl", _spl),
    "sentinel_one": ("s1ql", _s1ql),
    "crowdstrike": ("cql", _cql),
    "carbon_black_cloud": ("lucene", _carbon_black),
    "graylog": ("lucene", _graylog),
    "exabeam": ("exabeam", _exabeam),
    "google_secops": ("yara-l", _yara_l),
    "datadog": ("datadog", _datadog),
}


def _field(language: str, condition: dict[str, Any]) -> str:
    field = condition["field"]
    if not FIELD[language].fullmatch(field):
        raise Refused("exclusion_field", f"{field!r} is not a {language} field")
    return field


def _conjunction(platform: str, entry: dict[str, Any], word: str) -> str:
    language, render = CONDITION[platform]
    parts = [render(_field(language, c), _operator(c), c[_operator(c)]) for c in entry["match"]]
    return "(" + f" {word} ".join(parts) + ")"


# --- one compiler per platform ---------------------------------------------------------------


def _raw(platform: str, entry: dict[str, Any]) -> str:
    text = entry["raw"].strip()
    if platform in RAW_STAGES:
        if not text.startswith("|"):
            raise Refused("exclusion_not_a_filter", "a pipeline `raw` starts with `|`")
        verbs = {
            "splunk": {"search", "where", "regex"},
            "sentinel": {"where", "filter", "search", "join"},
            "microsoft_defender": {"where", "filter", "search", "join"},
        }.get(platform)
        for stage in re.findall(r"(?:^|\n)\s*\|\s*(\w+)?([^\n]*)", text):
            if verbs is not None and (
                stage[0] not in verbs or (stage[0] == "join" and "kind=leftanti" not in stage[1].replace(" ", ""))
            ):
                raise Refused("exclusion_not_a_filter", f"`{stage[0]}` does more than remove rows")
        if platform == "crowdstrike":
            for name in re.findall(r"([\w:]+)\(", re.sub(r'"[^"]*"|/[^/]*/', "", text)):
                if name not in CQL_FILTERS and name.lower() not in {"and", "or", "not"}:
                    raise Refused("exclusion_not_a_filter", f"`{name}` does more than remove events")
    elif platform in RAW_EXPRESSION:
        if text.startswith("|"):
            raise Refused("exclusion_not_a_filter", "an expression `raw` has no pipeline")
    else:
        raise _unsupported(platform, "`raw`")
    if text.count("(") != text.count(")"):
        raise Refused("exclusion_query", "unbalanced parentheses")
    return text


def _lets(base: str, entries: list[dict[str, Any]]) -> list[str]:
    bound: dict[str, Any] = {}
    for entry in entries:
        for name, value in entry.get("let", {}).items():
            if not isinstance(value, str | int | float | bool):
                raise Refused("exclusion_let", f"`{name}` is not a scalar")
            if name in bound and (type(bound[name]), bound[name]) != (type(value), value):
                raise Refused("exclusion_let", f"`{name}` has two values")
            if re.search(rf"\blet\s+{re.escape(name)}\b", base):
                raise Refused("exclusion_let", f"the query already declares `{name}`")
            bound[name] = value
    return [f"let {k} = {_double_quoted(v) if isinstance(v, str) else _scalar(v)};" for k, v in bound.items()]


def _pipeline(platform: str, base: str, entries: list[dict[str, Any]]) -> str:
    matched = [e for e in entries if "match" in e]
    stages = []
    separate = []
    if platform == "crowdstrike":
        for entry in [e for e in matched if any("cidr" in c for c in e["match"])]:
            if len(entry["match"]) != 1:
                raise _unsupported(platform, "`cidr` beside another condition: a function takes no `and`")
            condition = entry["match"][0]
            field = _field("cql", condition)
            ranges = ", ".join(map(_double_quoted, _values(condition["cidr"])))
            separate.append(f"| !cidr({field}, subnet=[{ranges}])")
            matched.remove(entry)
    if matched:
        word, either = ("AND", " OR ") if platform == "splunk" else ("and", " or ")
        groups = either.join(_conjunction(platform, e, word) for e in matched)
        head = {"splunk": "| search NOT (", "crowdstrike": "| !("}.get(platform, "| where not(")
        stages.append(f"{head}{groups})")
    stages += separate
    stages += [_raw(platform, e) for e in entries if "raw" in e]
    if platform == "crowdstrike" and base.rstrip().endswith("|"):
        # The query's last `|` is the one of the stage that follows.
        stages[0] = stages[0].removeprefix("|").lstrip()
    lets = _lets(base, entries) if platform in KQL else []
    return "\n".join([*lets, base.rstrip(), *stages])


def _expression(platform: str, base: str, entries: list[dict[str, Any]]) -> str:
    # Exabeam joins a context table lookup by `AND` or `AND NOT` only, never by `OR`.
    lookups = [e for e in entries if platform == "exabeam" and re.search(r"\bIN\s+\"", e.get("raw", ""))]
    entries = [e for e in entries if e not in lookups]
    groups = [_conjunction(platform, e, "AND") if "match" in e else _bracketed(platform, e) for e in entries]
    negated = {"sentinel_one": "AND !(", "datadog": "-("}.get(platform, "AND NOT (")
    # S1QL has `//` comments: the bracket goes on its own line, out of reach of one that ends the query.
    close = "\n)" if platform == "sentinel_one" else ")"
    joined = [f"{negated}{' OR '.join(groups)})"] if groups else []
    joined += [f"{negated}({_raw(platform, e)}))" for e in lookups]
    return " ".join([f"({base.strip()}{close}", *joined])


def _bracketed(platform: str, entry: dict[str, Any]) -> str:
    raw = _raw(platform, entry)
    comment = platform == "sentinel_one" and "//" in re.sub(r"'[^']*'", "", raw.splitlines()[-1])
    return f"({raw}\n)" if comment else f"({raw})"


def _events(base: str, entries: list[dict[str, Any]]) -> str:
    lines = []
    for entry in entries:
        body = _conjunction("google_secops", entry, "and") if "match" in entry else f"({_raw('google_secops', entry)})"
        variables = set(re.findall(r"\$(\w+)\.", body))
        if len(variables) > 1:
            raise Refused("exclusion_field", "one event variable per exclusion")
        for variable in variables:
            if not re.search(rf"\${variable}\.", base):
                raise Refused("exclusion_field", f"`${variable}` is not an event variable of `events`")
        lines.append(f"not {body}")
    return "\n".join([base.rstrip(), *lines])


def _esql_query(base: str, entries: list[dict[str, Any]]) -> str:
    groups = []
    for entry in entries:
        if "raw" in entry:
            continue
        parts = [_esql(_field("esql", c), _operator(c), c[_operator(c)]) for c in entry["match"]]
        groups.append("(" + " AND ".join(parts) + ")")
    stages = [f"| WHERE NOT COALESCE({' OR '.join(groups)}, false)"] if groups else []
    for entry in entries:
        if "raw" in entry:
            text = entry["raw"].strip()
            if not re.match(r"\|\s*where\b", text, re.I):
                raise Refused("exclusion_not_a_filter", "an ES|QL `raw` is `| WHERE …`")
            stages.append(text)
    return "\n".join([base.rstrip(), *stages])


# How the goldens name a field that ECS does not define: this model has no catalogue of ECS.
NO_ECS_FIELD = "custom."


def _elastic_filters(filters: list[Any], entries: list[dict[str, Any]]) -> list[Any]:
    should = []
    for entry in entries:
        if "raw" in entry:
            raise _unsupported("elastic", "`raw` outside an `esql` rule")
        must = []
        for condition in entry["match"]:
            field, op = _field("esql", condition), _operator(condition)
            clauses: list[dict[str, Any]] = []
            for value in _values(condition[op]):
                if op == "cidr" or (op == "is" and not isinstance(value, str)):
                    clauses.append({"term": {field: {"value": value}}})
                elif op == "is" and field.startswith(NO_ECS_FIELD) and value.lower() == value.upper():
                    # The index may map it as `ip`, number or date, which refuse `case_insensitive`.
                    clauses.append({"term": {field: {"value": value}}})
                elif op == "is":
                    clauses.append({"term": {field: {"value": value, "case_insensitive": True}}})
                else:
                    body = _glob(value, "\\*?")
                    body = {"contains": f"*{body}*", "starts_with": f"{body}*", "ends_with": f"*{body}"}[op]
                    clauses.append({"wildcard": {field: {"value": body, "case_insensitive": True}}})
            must.append(clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}})
        should.append({"bool": {"filter": must}})
    meta = {"alias": "opentide exclusions", "disabled": False, "negate": True, "type": "custom"}
    return [*filters, {"meta": meta, "query": {"bool": {"should": should, "minimum_should_match": 1}}}]


def _sigma(detection: dict[str, Any], entries: list[dict[str, Any]]) -> dict[str, Any]:
    if any(str(name).startswith("opentide_exclusion_") for name in detection):
        raise Refused("exclusion_duplicate", "a selection of the rule uses the reserved prefix `opentide_exclusion_`")
    out = {k: v for k, v in detection.items() if k != "condition"}
    added = ["opentide_exclusion_" + entry["name"].replace("-", "_") for entry in entries]
    for taken in re.findall(r"\ball\s+of\s+([^\s()]+)", str(detection["condition"]), re.IGNORECASE):
        if taken.lower() == "them" or any(fnmatch.fnmatchcase(name, taken) for name in added):
            raise Refused("exclusion_query", f"`all of {taken}` asks for the exclusions' own selections too")
    for entry in entries:
        if "raw" in entry:
            raise _unsupported("harfanglab", "`raw`")
        selection: dict[str, Any] = {}
        for condition in entry["match"]:
            field, op = _field("sigma", condition), _operator(condition)
            suffix = {"is": "", "contains": "|contains", "starts_with": "|startswith", "ends_with": "|endswith", "cidr": "|cidr"}[op]
            if field + suffix in selection:
                raise Refused("exclusion_invalid", f"`{field}` with `{op}` twice in one entry: Sigma holds it once")
            if isinstance(condition[op], list) and any(isinstance(v, bool) for v in condition[op]):
                raise _unsupported("harfanglab", "a boolean in a list")
            if op == "cidr":
                values = [str(ipaddress.ip_network(v)) if "/" not in v else v for v in _values(condition[op])]
            else:
                values = [_glob(v, "\\*?") if isinstance(v, str) else v for v in _values(condition[op])]
            selection[field + suffix] = values if isinstance(condition[op], list) else values[0]
        out["opentide_exclusion_" + entry["name"].replace("-", "_")] = selection
    out["condition"] = f"({detection['condition']}) and not 1 of opentide_exclusion_*"
    return out


def _falco_value(text: str) -> str:
    """The text as Falco's bare text holds it, else in quotes."""
    return text if re.fullmatch(r"[A-Za-z0-9_./:*\[\]\\][A-Za-z0-9_./:*\[\]\\-]*", text) else _double_quoted(text)


def _falco_glob(text: str) -> str:
    out = ""
    for c in text:
        if c in "*?[":
            out += f"[{c}]"
        elif c.isascii() and c.isalpha():
            out += f"[{c.lower()}{c.upper()}]"
        else:
            out += "\\\\" if c == "\\" else c
    return out


def _falco_condition(source: str | None, field: str, op: str, value: Any) -> tuple[str, list[str]]:
    """The comparison and its values. `source` is None on a tuning of a rule Falco does not ship."""
    values = _values(value)
    if field in FALCO_NETS:
        if op != "cidr":
            raise _unsupported("sysdig", f"`{op}` on `{field}`, which is a network")
        return "=", values
    if field == "evt.type" and source in (None, "syscall"):
        names = [_scalar(v).lower() for v in values]
        if op != "is" or not FALCO_EVENTS.issuperset(names):
            raise _unsupported("sysdig", f"`{op}` on `{field}`, except `is` with the name of an event")
        return "=", names
    kind = FALCO_TYPES.get(field)
    if kind is None:
        raise Refused("exclusion_field", f"`{field}` is not a field of the source")
    if op == "cidr":
        raise _unsupported("sysdig", f"`cidr` on `{field}`, which is not a network field")
    if kind == "BOOL" or kind in FALCO_NUMBERS or kind == "IPADDR":
        fits = {
            "BOOL": lambda v: isinstance(v, bool),
            "IPADDR": lambda v: isinstance(v, str) and _is_address(v),
        }.get(kind, lambda v: type(v) is int and FALCO_NUMBERS[kind][0] <= v <= FALCO_NUMBERS[kind][1])
        if op != "is" or not all(map(fits, values)):
            raise _unsupported("sysdig", f"`{op}` on `{field}`, whose type is {kind}")
        return "=", [_scalar(v) for v in values]
    if kind != "CHARBUF":
        raise _unsupported("sysdig", f"`{op}` on `{field}`, whose type is {kind}")
    if any(isinstance(v, float) for v in values):
        raise _unsupported("sysdig", "a number with a fraction on a text, whose digits the file does not keep")
    texts = [_scalar(v) for v in values]
    if any(not c.isascii() and c.lower() != c.upper() for text in texts for c in text):
        raise _unsupported("sysdig", "a letter other than a to z, whose case Falco does not ignore")
    if op == "is" and all(text.lower() == text.upper() for text in texts):
        return "=", [_double_quoted(text) for text in texts]
    if source in (None, "windows"):
        if op != "contains":
            raise _unsupported("sysdig", f"`{op}` on a windows rule, or one whose source is not known")
        # In capitals and quotes no word of it reads as a list's name.
        return "icontains", [_double_quoted("".join(c.upper() if c.isascii() else c for c in text)) for text in texts]
    before, after = {"is": ("", ""), "contains": ("*", "*"), "starts_with": ("", "*"), "ends_with": ("*", "")}[op]
    return "glob", [_falco_value(before + _falco_glob(text) + after) for text in texts]


def _is_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    # Falco reads no IPv4 address written as IPv6.
    return getattr(address, "ipv4_mapped", None) is None


def _falco(exceptions: list[Any], entries: list[dict[str, Any]], source: str | None = "syscall") -> list[Any]:
    if any(str(exception.get("name", "")).startswith("opentide_") for exception in exceptions):
        raise Refused("exclusion_duplicate", "an exception of the rule uses the reserved prefix `opentide_`")
    out = list(exceptions)
    for entry in entries:
        if "raw" in entry:
            raise _unsupported("sysdig", "`raw`")
        fields, comps, columns = [], [], []
        for condition in entry["match"]:
            field, op = _field("falco", condition), _operator(condition)
            comp, values = _falco_condition(source, field, op, condition[op])
            fields.append(field)
            comps.append(comp)
            columns.append(values)
        out.append(
            {
                "name": "opentide_" + entry["name"].replace("-", "_"),
                "fields": fields,
                "comps": comps,
                "values": [list(row) for row in product(*columns)],
            }
        )
    return out


def compile_platform(
    platform: str, base: Any, entries: list[dict[str, Any]], part: str = "query", snapshot: str | None = None
) -> Any:
    """The deployed query (or body part) for the applicable `entries`, in composition order."""
    if not entries:
        return base
    if MODES[platform] == "unsupported" or (platform, part) in {
        ("harfanglab", "yara"),
        ("elastic", "machine_learning"),
    }:
        raise Refused("exclusion_unsupported", f"{platform} takes no exclusion")
    if platform == "elastic":
        return _esql_query(base, entries) if part == "esql" else _elastic_filters(base, entries)
    if platform == "harfanglab":
        return _sigma(base, entries)
    if platform == "sysdig":
        # `part` is the rule's event source, or `tuning` where the block does not say it:
        # then `snapshot` is the source the tenant's snapshot gives the tuned rule.
        source = snapshot if snapshot in FALCO_SOURCES else None
        return _falco(base, entries, {"query": "syscall", "tuning": source}.get(part, part))
    if platform == "google_secops":
        return _events(base, entries)
    if platform in RAW_STAGES:
        return _pipeline(platform, base, entries)
    return _expression(platform, base, entries)


# --- the entry and the file ------------------------------------------------------------------

ENTRY_KEYS = {"name", "reason", "owner", "expires", "ticket", "enabled", "match"}
RULE_KEYS = ENTRY_KEYS | {"tenants", "raw", "let", "false_positive"}
FILE_KEYS = ENTRY_KEYS | {"conditions"}


def _date(value: Any) -> dt.date | None:
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        return value
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            return None
    return None


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and not re.search(r"[\x00-\x1f\x7f]", value)


def _names(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(_text(v) for v in value) and len(set(value)) == len(value)


def _conditions_ok(conditions: Any) -> bool:
    if not isinstance(conditions, list) or not conditions:
        return False
    for condition in conditions:
        if not isinstance(condition, dict) or len(condition) != 2 or not _text(condition.get("field")):
            return False
        op = next(iter(set(condition) - {"field"}))
        value = condition[op]
        if op not in OPERATORS or (isinstance(value, list) and (not value or op not in {"is", "cidr"})):
            return False
        for item in _values(value):
            if op == "is" and isinstance(item, bool | int | float):
                continue
            if not _text(item):
                return False
            if op == "cidr":
                try:
                    if ipaddress.ip_network(item).prefixlen == 0:
                        return False
                except ValueError:
                    return False
    return True


def _entry_codes(entry: Any, home: str) -> set[str]:
    if not isinstance(entry, dict):
        return {"exclusion_invalid"}
    codes = set()
    allowed = RULE_KEYS if home == "rule" else FILE_KEYS
    if (
        set(entry) - allowed
        or not isinstance(entry.get("name"), str)
        or not NAME.fullmatch(entry["name"])
        or not _text(entry.get("reason"))
        or not _text(entry.get("owner"))
        or ("ticket" in entry and not _text(entry["ticket"]))
        or not isinstance(entry.get("enabled", True), bool)
        or ("tenants" in entry and not _names(entry["tenants"]))
        or ("false_positive" in entry and not _text(entry["false_positive"]))
        or ("expires" in entry and _date(entry["expires"]) is None)
        or ("let" in entry and ("raw" not in entry or not isinstance(entry["let"], dict)))
    ):
        codes.add("exclusion_invalid")
    if home == "rule":
        if ("match" in entry) == ("raw" in entry):
            codes.add("exclusion_invalid")
        elif "match" in entry and not _conditions_ok(entry["match"]):
            codes.add("exclusion_invalid")
        elif "raw" in entry and not (isinstance(entry["raw"], str) and entry["raw"].strip()):
            codes.add("exclusion_invalid")
        if "expires" not in entry and "tenants" in entry:
            codes.add("exclusion_missing_expiry")
    else:
        match = entry.get("match")
        if not isinstance(match, dict) or not match or not set(match) <= set(MODES):
            codes.add("exclusion_invalid")
        elif not all(_conditions_ok(c) for c in match.values()):
            codes.add("exclusion_invalid")
        conditions = entry.get("conditions", {})
        if (
            not isinstance(conditions, dict)
            or set(conditions) - {"rules", "flags", "tenants", "status"}
            or not all(_names(v) for v in conditions.values())
        ):
            codes.add("exclusion_invalid")
        elif not {"rules", "flags"} & set(conditions):
            codes.add("exclusion_targets")
        if "expires" not in entry:
            codes.add("exclusion_missing_expiry")
    return codes


def merge(layers: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """`[[exclusions]]` across layers, lowest first: a later entry of a name replaces it whole."""
    merged: dict[str, dict[str, Any]] = {}
    for layer in layers:
        for entry in layer:
            merged[entry["name"]] = entry
    return list(merged.values())


def _days(value: Any) -> int | None:
    found = re.fullmatch(r"([1-9]\d*)d", value) if isinstance(value, str) else None
    return int(found[1]) if found else None


def targets(entry: dict[str, Any], rule: dict[str, Any], platform: str, block: dict[str, Any]) -> bool:
    """Whether a workspace entry targets a rule's block, whatever the tenant."""
    conditions = entry.get("conditions", {})
    return (
        platform in entry["match"]
        and ("rules" not in conditions or rule["uuid"] in conditions["rules"])
        and ("flags" not in conditions or bool(set(conditions["flags"]) & set(block.get("flags", []))))
        and ("status" not in conditions or block.get("status") in conditions["status"])
    )


def applicable(
    rule: dict[str, Any], platform: str, tenant: str | None, today: dt.date, workspace: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The entries that apply to (rule, platform, tenant) on `today`, in composition order.

    ``tenant`` is None for the preview tenant, which no tenant-scoped entry reaches.
    """
    block = rule["configurations"][platform]

    def live(entry: dict[str, Any]) -> bool:
        ends = _date(entry.get("expires"))
        return entry.get("enabled", True) and (ends is None or today <= ends)

    def reaches(tenants: list[str] | None) -> bool:
        return tenants is None or tenant in tenants

    own = [e for e in block.get("exclusions", []) if live(e) and reaches(e.get("tenants"))]
    shared = [
        {**{k: v for k, v in e.items() if k != "conditions"}, "match": e["match"][platform]}
        for e in workspace
        if live(e) and targets(e, rule, platform, block) and reaches(e.get("conditions", {}).get("tenants"))
    ]
    return sorted(own, key=lambda e: e["name"]) + sorted(shared, key=lambda e: e["name"])


def _names_no_false_positive(rule: dict[str, Any], entry: Any) -> bool:
    """`false_positive` names an entry of `fidelity.false_positives`, a list `rule::1.x` does not have."""
    known = [f["name"] for f in rule.get("fidelity", {}).get("false_positives", [])]
    return isinstance(entry, dict) and "false_positive" in entry and entry["false_positive"] not in known


# Keys the fixtures use that ECS defines with one value per event. An implementation reads all of ECS.
ECS_ONE_VALUE = {"host.id", "host.name", "source.ip", "user.id", "user.name"}
AT_LEAST = r"\s*>=?\s*\d+(?:\.\d+)?"


def _only_on(entry: dict[str, Any], keys: list[str]) -> bool:
    """Whether every condition is on a key that holds one value, so the entry takes all there is about a value."""
    fields = {c["field"] for c in entry.get("match", [])}
    return bool(fields) and fields <= set(keys) & ECS_ONE_VALUE


def _joined(condition: str, comparison: str, words: str) -> bool:
    """Whether `condition` is only `comparison`s joined by `words` and grouped by parentheses."""
    left = re.sub(comparison, " ", condition)
    return left != condition and re.fullmatch(rf"(?:\s|[()]|{words})*", left) is not None


def _elastic_only_removes(block: dict[str, Any], entry: dict[str, Any]) -> bool:
    kind = block.get("type", block.get("part", "query"))
    if kind == "new_terms":
        return _only_on(entry, block.get("new_terms", {}).get("fields", []))
    if kind != "eql":
        return kind in {"query", "threshold", "threat_match", "esql", "filters"}
    query = re.sub(r"//[^\n]*|/\*.*?\*/", " ", re.sub(r'"""|"(?:\\.|[^"\\])*"', '""', str(block.get("query", ""))), flags=re.S)
    if "|" in query:
        return False
    if re.search(r"!\s*\[|\buntil\b", query) is None:
        return True
    keys = re.match(r"\s*sequence\s+by\s+([\w.@]+(?:\s*,\s*[\w.@]+)*)", query)
    return keys is not None and _only_on(entry, re.split(r"\s*,\s*", keys[1]))


def _secops_only_removes(block: dict[str, Any], entry: dict[str, Any]) -> bool:
    condition = str(block.get("condition", ""))
    events = set(re.findall(r"\$(\w+)\.", str(block.get("events", ""))))
    body = entry.get("raw") or " ".join(c["field"] for c in entry.get("match", []))
    mine = set(re.findall(r"\$(\w+)\.", body))
    if re.search(r"(?:!|\bnot\b)\s*\(", condition, flags=re.I) or re.search(r"[<>=]\s*[#$]|[-+*/]", condition):
        return False
    for negated, sigil, name, bound in re.findall(r"((?:!|\bnot\b)?)\s*([#$])(\w+)\s*((?:[<>!]?=|[<>])?)", condition, flags=re.I):
        if name in events and name not in mine:
            continue
        if negated or bound not in {"", ">", ">="}:
            return False
        if sigil == "$" and name not in events and "match" in block:
            outcome = re.search(rf"\${name}\s*=\s*(.+)", str(block.get("outcome", "")))
            if outcome is None or re.fullmatch(r"(?:count|count_distinct|max)\([^()]*\)\s*", outcome[1]) is None:
                return False
    return True


def adds_alerts(platform: str, block: dict[str, Any], entry: dict[str, Any]) -> bool:
    """Whether the form of the rule leaves open that removing an event or a row raises an alert.

    The table of specs/exclusions.md#what-an-exclusion-reaches: what it does not name is refused.
    """
    trigger = block.get("trigger") or {}
    if platform == "elastic":
        return not _elastic_only_removes(block, entry)
    if platform == "google_secops":
        return not _secops_only_removes(block, entry)
    if platform == "sentinel":
        nrt = (block.get("scheduling") or {}).get("nrt") is True
        return not nrt and trigger.get("operator", "GreaterThan") != "GreaterThan"
    if platform == "splunk":
        when = trigger.get("when", trigger.get("condition", "always"))
        if when == "always" and not trigger.get("comparator"):
            return False
        return when == "custom" or "custom_condition" in trigger or trigger.get("comparator") != "greater than"
    if platform == "exabeam":
        thresholds = [s["threshold"] for s in block.get("sequences", []) if s.get("threshold")]
        return any(
            t["function"] != "value" and (t["function"] not in {"count", "unique_count", "max"} or t["operator"] != "more_than")
            for t in thresholds
        )
    if platform == "graylog":
        condition = (block.get("aggregation") or {}).get("condition")
        return condition is not None and not _joined(condition, rf"\b(?:count|card|max)\([^()]*\){AT_LEAST}", "AND|OR")
    if platform == "datadog":
        detection = block.get("detection") or {}
        method = detection.get("method", "threshold")
        if method == "third_party":
            return False
        if method not in {"threshold", "sequence"} or any("sum" in q for q in block.get("queries", [])):
            return True
        conditions = [str(c.get("condition", "")) for c in block.get("cases", []) + detection.get("steps", [])]
        return not all(_joined(c, rf"\b[a-z][a-z0-9_]*{AT_LEAST}", r"&&|\|\||THEN") for c in conditions)
    return False


BASE_KEY = {"google_secops": "events", "harfanglab": "sigma", "sysdig": "exceptions"}


def check_workspace(case: dict[str, Any]) -> set[str]:
    """Every `exclusion_*` code a case's workspace raises."""
    codes: set[str] = set()
    today = _date(case["today"])
    head = _date(case.get("head_date", case["today"]))
    assert today is not None and head is not None
    tenants: dict[str, list[str]] = case["tenants"]
    layers = [tomllib.loads(text) for text in case.get("layers", [case.get("exclusions_toml", "")])]
    settings = {"max_lifetime": "365d", "warn_before": "14d"}
    for layer in layers:
        extra = layer.get("settings", {})
        if set(layer) - {"schema", "settings", "exclusions"} or set(extra) - set(settings):
            codes.add("exclusion_invalid")
        settings |= {k: v for k, v in extra.items() if k in settings}
        if layer.get("schema", "exclusions.policy::1.0") != "exclusions.policy::1.0":
            codes.add("exclusion_invalid")
        names = [e.get("name") for e in layer.get("exclusions", [])]
        if len(set(names)) != len(names):
            codes.add("exclusion_duplicate")
    lifetime, warn = _days(settings["max_lifetime"]), _days(settings["warn_before"])
    if lifetime is None or warn is None:
        return codes | {"exclusion_invalid"}

    workspace = merge([[e for e in layer.get("exclusions", []) if "name" in e] for layer in layers])
    before = {(e["home"], e["name"]): _date(e["expires"]) for e in case.get("unchanged", [])}
    entries = [("file", "file", e) for e in workspace]
    for layer in layers:
        entries += [("file", "file", e) for e in layer.get("exclusions", []) if "name" not in e]
    for rule in case.get("rules", []):
        for platform, block in rule["configurations"].items():
            own = block.get("exclusions", [])
            names = [e.get("name") for e in own if isinstance(e, dict) and "name" in e]
            if len(set(names)) != len(names):
                codes.add("exclusion_duplicate")
            entries += [("rule", f"{rule['uuid']}/{platform}", e) for e in own]
            if any(_names_no_false_positive(rule, e) for e in own):
                codes.add("exclusion_invalid")
            for entry in own:
                if isinstance(entry, dict) and set(entry.get("tenants") or []) - set(tenants.get(platform, [])):
                    codes.add("exclusion_unknown_tenant")

    for home, key, entry in entries:
        codes |= _entry_codes(entry, home)
        ends = _date(entry.get("expires")) if isinstance(entry, dict) else None
        if ends is None:
            continue
        if ends > head + dt.timedelta(days=lifetime) and before.get((key, entry.get("name"))) != ends:
            codes.add("exclusion_lifetime")
        if ends < today:
            codes.add("exclusion_expired")
        elif ends <= today + dt.timedelta(days=warn):
            codes.add("exclusion_expiring")
    if codes & {"exclusion_invalid", "exclusion_targets", "exclusion_missing_expiry"}:
        return codes

    for entry in workspace:
        known = {t for platform in entry["match"] for t in tenants.get(platform, [])}
        if set(entry["conditions"].get("tenants", [])) - known:
            codes.add("exclusion_unknown_tenant")
        if not any(targets(entry, r, p, b) for r in case.get("rules", []) for p, b in r["configurations"].items()):
            codes.add("exclusion_unused")
    catalogue: dict[str, list[str]] = case.get("fields", {})
    for rule in case.get("rules", []):
        for platform, block in rule["configurations"].items():
            own = {e["name"] for e in block.get("exclusions", [])}
            if own & {e["name"] for e in workspace if targets(e, rule, platform, block)}:
                codes.add("exclusion_duplicate")
            for tenant in [None, *(block.get("tenants") or tenants.get(platform, []))]:
                chosen = applicable(rule, platform, tenant, today, workspace)
                if platform in catalogue:
                    used = {c["field"] for e in chosen for c in e.get("match", [])}
                    if used - set(catalogue[platform]):
                        codes.add("exclusion_field_unknown")
                if any(adds_alerts(platform, block, e) for e in chosen):
                    codes.add("exclusion_adds_alerts")
                try:
                    part = block.get("part", "query")
                    base = block.get("filters", []) if platform == "elastic" and part != "esql" else block.get(BASE_KEY.get(platform, "query"), "")
                    compile_platform(platform, base, chosen, part)
                except Refused as refused:
                    codes.add(refused.code)
    return codes


# --- the state record ------------------------------------------------------------------------


def digest(entry: dict[str, Any]) -> str:
    """The digest of what an applicable entry compiles from, for one platform."""
    content = {key: entry[key] for key in ("match", "raw", "let") if key in entry}
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def state_errors(path: Path, doc: Any) -> list[str]:
    schema = json.loads(STATE_SCHEMA.read_text(encoding="utf-8"))
    errors = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(doc)]
    if errors:
        return errors
    if doc["object_uuid"] != path.stem:
        errors.append("object_uuid is not the file name")
    for platform, by_tenant in doc["platforms"].items():
        for tenant, records in by_tenant.items():
            names = [r["name"] for r in records]
            if names != sorted(set(names)):
                errors.append(f"{platform}/{tenant}: names not unique and sorted")
            for record in records:
                if record["expires"] is None and record["source"] != "rule":
                    errors.append(f"{platform}/{tenant}/{record['name']}: only a rule exclusion has no expiry")
                if record["expires"] is not None and _date(record["expires"]) is None:
                    errors.append(f"{platform}/{tenant}/{record['name']}: expires is not a date")
    canonical = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if not errors and path.read_text(encoding="utf-8") != canonical:
        errors.append("not in canonical form")
    return errors


# --- the checks ------------------------------------------------------------------------------


def declared_codes() -> dict[str, str]:
    """The `exclusion_*` codes of specs/validation.md, with their level."""
    text = (ROOT / "specs" / "validation.md").read_text(encoding="utf-8")
    return dict(re.findall(r"^\| `(exclusion_[a-z_]+)` \| (error|warning) \|", text, flags=re.M))


def golden_errors(path: Path) -> list[str]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    errors = []
    for case in doc["cases"]:
        where = f"{path.name}: {case['name']}"
        names = [entry.get("name") for entry in case["exclusions"]]
        if names != sorted(names):
            errors.append(f"{where}: entries are not in name order, the order they compose in")
        for entry in case["exclusions"]:
            full = {"reason": "Expected.", "owner": "soc", **entry}
            if _entry_codes(full, "rule"):
                errors.append(f"{where}: `{entry.get('name')}` is not a valid entry")
        try:
            got = compile_platform(doc["platform"], case.get("base", doc.get("base")), case["exclusions"], case.get("part", "query"), case.get("snapshot"))
        except Refused as refused:
            if case.get("refused") != refused.code:
                errors.append(f"{where}: refused with {refused}")
            continue
        if "refused" in case:
            errors.append(f"{where}: compiles, expected {case['refused']}")
        elif got != (case["compiled"].rstrip("\n") if isinstance(case["compiled"], str) else case["compiled"]):
            errors.append(f"{where}: compiled differs, got:\n{got}")
    return errors


def request_errors(path: Path) -> list[str]:
    """A native platform's whole request: the base create with the compiled exceptions in it."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    want = json.loads((ROOT / doc["base"]).read_text(encoding="utf-8"))
    details = want["body"]["details"]
    details["exceptions"] = compile_platform("sysdig", details.get("exceptions", []), doc["exclusions"])
    errors = [f"requests/{path.name}: `{e['name']}` is not a valid entry" for e in doc["exclusions"] if _entry_codes(e, "rule")]
    return errors + ([] if doc["request"] == want else [f"requests/{path.name}: request differs, expected:\n{want}"])


def form_errors(path: Path) -> list[str]:
    """Each rule form is taken or refused, and a refusal names text of the rule and advice the spec has."""
    section = (ROOT / "specs" / "exclusions.md").read_text(encoding="utf-8").split("#### What the finding says")[1]
    advice = set(re.findall(r"^\| `(\w+)` \|", section.split("\n### ")[0], flags=re.M))
    errors, used = [], set()
    for form in yaml.safe_load(path.read_text(encoding="utf-8"))["forms"]:
        where = f"{path.name}: {form['platform']}: {form['name']}"
        refused = adds_alerts(form["platform"], form["block"], {"match": [{"field": form["field"], "is": "x"}]})
        if refused != ("instead" in form):
            errors.append(f"{where}: is {'refused' if refused else 'taken'}")
        if "qualifies" in form and (form["qualifies"] != "none" or form.get("instead") not in ("missing", "new_terms")):
            errors.append(f"{where}: `qualifies: none` is only for a refusal of the rows `missing` and `new_terms`")
        if "instead" in form:
            used.add(form["instead"])
            if form["names"] not in yaml.safe_dump(form["block"], width=10**6).replace("'", ""):
                errors.append(f"{where}: `names` is not text of the rule")
    if used != advice:
        errors.append(f"{path.name}: advice without a form, or a form without advice: {sorted(used ^ advice)}")
    return errors


def check_exclusion_fixtures() -> list[str]:
    errors: list[str] = []
    errors.extend(form_errors(FIXTURES / "forms.yaml"))
    for platform in sorted(name for name, mode in MODES.items() if mode == "native"):
        requests = sorted((FIXTURES / "requests").glob(f"{platform}-*.json"))
        if not requests:
            errors.append(f"fixtures/exclusions/requests: no request golden for {platform}")
        for path in requests:
            errors += request_errors(path)
    goldens = {p.stem for p in (FIXTURES / "compiled").glob("*.yaml")}
    if goldens != set(MODES):
        errors.append(f"fixtures/exclusions/compiled: platforms {sorted(goldens ^ set(MODES))} missing or unknown")
    for path in sorted((FIXTURES / "compiled").glob("*.yaml")):
        errors += golden_errors(path)
    declared = declared_codes()
    covered: dict[str, str] = {}
    for level, folder in (("error", "invalid"), ("warning", "warning"), ("", "valid")):
        paths = sorted((FIXTURES / "cases" / folder).glob("*.yaml"))
        if not paths:
            errors.append(f"fixtures/exclusions/cases/{folder}: empty")
        for path in paths:
            case = yaml.safe_load(path.read_text(encoding="utf-8"))
            got, want = check_workspace(case), set(case.get("codes", []))
            if got != want:
                errors.append(f"cases/{folder}/{path.name}: raises {sorted(got)}, expected {sorted(want)}")
            if folder == "valid" and want or folder != "valid" and not want:
                errors.append(f"cases/{folder}/{path.name}: `codes` does not fit the folder")
            for code in want:
                if declared.get(code) != level:
                    errors.append(f"cases/{folder}/{path.name}: `{code}` is not a {level} of specs/validation.md")
                covered[code] = level
    for code in sorted(set(declared) - set(covered)):
        errors.append(f"`{code}` has no case under fixtures/exclusions/cases/")
    for path in sorted((FIXTURES / "state" / "valid").glob("*.json")):
        errors += [f"state/valid/{path.name}: {e}" for e in state_errors(path, json.loads(path.read_text(encoding="utf-8")))]
    invalid = sorted((FIXTURES / "state" / "invalid").glob("*/*.json"))
    if not invalid:
        errors.append("fixtures/exclusions/state/invalid: empty")
    for path in invalid:
        if not state_errors(path, json.loads(path.read_text(encoding="utf-8"))):
            errors.append(f"state/invalid/{path.parent.name}: accepted")
    return errors


if __name__ == "__main__":
    found = check_exclusion_fixtures()
    print("\n".join(found) or "exclusion fixtures OK")
    raise SystemExit(bool(found))
