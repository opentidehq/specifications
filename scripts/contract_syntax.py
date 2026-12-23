"""Reference reading of the YAML side of a query contract (specs/contracts.md).

It checks what a reader decides before it parses a formula: the shape of `rule.contract`, that YAML
hands over each formula's exact text, which names a contract may declare or refer to, and the comment
keys in a query. It does not parse formulas or prove anything: that is opentide's.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import yaml

from object_fixtures import CheckError

CONTRACT_KEYS = ("spec", "context", "requires", "assume", "ensures", "accept", "proof")
PROOF_KEYS = ("lemmas", "by", "invariants")
BLOCK_KEYS = ("labels", "asserts", "tuning", "bindings", "summaries")
ASSUME_KEYS = ("of", "holds", "source", "reason", "expires")
ACCEPT_KEYS = ("obligation", "platform", "verdict", "reason", "owner", "expires")
SOURCES = ("documented", "measured", "judged")
ACCEPTED = ("bounded", "depends", "unknown")
IMPLIED = ("every block", "alert provenance", "non-vacuity", "tuning")
COMMENTS = ("label", "assert", "tuning")

# Names a definition cannot take: the standard library's, and the roots of ECS fields.
STD = frozenset(
    "abs alerts alerts_on any_of append_arg carries catches chain cidr cmd_insert coalesce exact first_seen max min"
    " only option_chars outlier path_alias present ps_abbrev query rename rows same_run sequence slow split_keys"
    " trace whitespace window".split()
)
FIELD_ROOTS = frozenset(
    "agent as aws azure base client cloud code_signature container data_stream destination device dll dns ecs elf"
    " email error event faas file gcp geo group hash host http interface labels log macho message network observer"
    " orchestrator organization os package pe process registry related risk rule server service source span target"
    " threat timestamp tls transaction url user user_agent vlan volume vulnerability x509".split()
)
KEYWORDS = frozenset(
    "as async await box break choose const continue crate do dyn else enum exists extern false fn for forall if impl"
    " implies in is let loop match mod move mut old pub ref result return self spec static struct super trait true"
    " type unsafe use where while yield".split()
)

NAME = r"[a-z_][A-Za-z0-9_]*"
DEFINITION = re.compile(rf"({NAME})(\(\s*{NAME}(\s*,\s*{NAME})*\s*\))?\Z")
CALL = re.compile(r"[A-Za-z_][A-Za-z0-9_.:]*\(.*\)\Z")
TOKEN = re.compile(r'r"[^"]*"|r#".*?"#|"(?:\\.|[^"\\])*"|//[^\n]*|[()\[\]{}]', re.S)
COMMENT_KEY = re.compile(r"(?://|```)[ \t]*@(\w+)(:?)[ \t]*([^\n`]*)")
PAIRS = {")": "(", "]": "[", "}": "{"}


def _balanced(formula: str) -> bool:
    """Whether brackets outside strings and comments match."""
    stack: list[str] = []
    for token in TOKEN.findall(formula):
        if token in PAIRS.values():
            stack.append(token)
        elif token in PAIRS and (not stack or stack.pop() != PAIRS[token]):
            return False
    return not stack


def _strip(formula: str) -> str:
    """A formula without its strings and comments."""
    return re.sub(TOKEN, lambda m: m[0] if len(m[0]) == 1 else " ", formula)


def _same(formula: str) -> str:
    """The text two spellings of one formula share: spacing does not count."""
    return " ".join(formula.split())


class _Reader:
    def __init__(self) -> None:
        self.errors: list[CheckError] = []

    def add(self, code: str, message: str, path: str) -> None:
        self.errors.append(CheckError(code, message, path))

    def mapping(self, node: yaml.Node | None, path: str, allowed: tuple[str, ...] | None = None) -> list[tuple[str, yaml.Node]]:
        if node is None or _null(node):
            return []
        if not isinstance(node, yaml.MappingNode):
            self.add("invalid_type", "must be a mapping", path)
            return []
        out = []
        for key, value in node.value:
            name = str(key.value)
            if allowed is not None and name not in allowed:
                self.add("unknown_key", f"{name!r} is not a key here", f"{path}.{name}")
            else:
                out.append((name, value))
        return out

    def items(self, node: yaml.Node | None, path: str) -> list[tuple[str, yaml.Node]]:
        if node is None or _null(node):
            return []
        if not isinstance(node, yaml.SequenceNode):
            self.add("invalid_type", "must be a list", path)
            return []
        return [(f"{path}[{index}]", item) for index, item in enumerate(node.value)]

    def formula(self, node: yaml.Node, path: str) -> str:
        """A formula's text, or "" when YAML does not give it exactly."""
        problem = None
        if node.anchor_name is not None:
            problem = "a leading `&` is a YAML anchor: use a `|` block"
        elif node.explicit_tag:
            problem = "a leading `!` is a YAML tag: use a `|` block"
        elif not isinstance(node, yaml.ScalarNode):
            problem = "must be one formula: use a `|` block when it starts with `[` or `{`"
        elif node.style in ("'", '"', ">"):
            problem = "a formula is never quoted or folded: write it plain, or in a `|` block"
        elif node.style is None and node.start_mark.line != node.end_mark.line and "//" in _strings_out(node.value):
            problem = "YAML joins the lines, so `//` hides the rest: use a `|` block"
        elif not node.value.strip():
            problem = "is empty"
        elif not _balanced(node.value):
            problem = "brackets do not match: a plain value ends at ` #`, so use a `|` block"
        if problem:
            self.add("contract_syntax", problem, path)
            return ""
        return node.value

    def text(self, fields: dict[str, yaml.Node], name: str, path: str) -> str:
        node = fields.get(name)
        if node is None or _null(node) or not str(node.value).strip():
            self.add("missing_field", "must be a non-empty string", f"{path}.{name}")
            return ""
        if not isinstance(node, yaml.ScalarNode):
            self.add("invalid_type", "must be a string", f"{path}.{name}")
            return ""
        return str(node.value)


class _Loader(yaml.SafeLoader):
    """SafeLoader whose nodes keep what decides whether a scalar is its own text."""

    def compose_node(self, parent: Any, index: Any) -> yaml.Node:
        event = self.peek_event()
        node = super().compose_node(parent, index)
        if not isinstance(event, yaml.AliasEvent):
            node.anchor_name = event.anchor
            node.explicit_tag = event.tag is not None
        else:
            node.anchor_name = event.anchor
        return node


def _null(node: yaml.Node) -> bool:
    return node.tag == "tag:yaml.org,2002:null"


def _strings_out(formula: str) -> str:
    return re.sub(r'r"[^"]*"|"(?:\\.|[^"\\])*"', '""', formula)


def _get(node: yaml.Node | None, *keys: str) -> yaml.Node | None:
    for key in keys:
        if not isinstance(node, yaml.MappingNode):
            return None
        node = next((value for name, value in node.value if name.value == key), None)
    return node


def _definitions(reader: _Reader, node: yaml.Node | None, path: str, taken: set[str], values: bool) -> Iterator[tuple[str, str]]:
    """Each definition's path and text. `values`: a list constant is allowed."""
    for key, value in reader.mapping(node, path):
        here = f"{path}.{key}"
        match = DEFINITION.match(key)
        if not match:
            reader.add("contract_syntax", "a definition is `name` or `name(x, y)`", here)
            continue
        name = match.group(1)
        if name in taken:
            reader.add("contract_name_taken", f"{name!r} is already declared", here)
        elif name in STD or name in FIELD_ROOTS or name in KEYWORDS:
            reader.add("contract_name_taken", f"{name!r} is a standard name, a field root or a keyword", here)
        taken.add(name)
        if values and isinstance(value, yaml.SequenceNode):
            for at, item in reader.items(value, here):
                if not isinstance(item, yaml.ScalarNode):
                    reader.add("invalid_type", "must be text, a number or a boolean", at)
                elif item.style is None and re.match(r'r#?"', item.value):
                    reader.add("contract_syntax", 'a list holds values, not formulas: drop the `r"…"`', at)
        else:
            yield here, reader.formula(value, here)


def _circular(reader: _Reader, formula: str, path: str) -> None:
    if re.search(r"\bquery\s*\.\s*value\b", _strip(formula)):
        reader.add("contract_circular", "an intent that reads the query proves nothing", path)


def _assume(reader: _Reader, node: yaml.Node | None, path: str) -> None:
    for here, item in reader.items(node, path):
        fields = dict(reader.mapping(item, here, ASSUME_KEYS))
        of = reader.text(fields, "of", here)
        if of and not CALL.match(of):
            reader.add("contract_syntax", "names one call and its arguments: `NAME(x, y)`", f"{here}.of")
        reader.text(fields, "reason", here)
        source = reader.text(fields, "source", here)
        if source and source not in SOURCES:
            reader.add("invalid_value", f"{source!r} is not one of {', '.join(SOURCES)}", f"{here}.source")
        if "holds" not in fields:
            reader.add("missing_field", "must be a formula", f"{here}.holds")
            continue
        holds = reader.formula(fields["holds"], f"{here}.holds")
        _circular(reader, holds, f"{here}.holds")
        if re.search(r"\balerts(_on)?\b", _strip(holds)):
            reader.add("contract_circular", "an assumption is about one call, never about the alerts", f"{here}.holds")


def _accept(reader: _Reader, node: yaml.Node | None, path: str, obligations: set[str], blocks: set[str]) -> None:
    for here, item in reader.items(node, path):
        fields = dict(reader.mapping(item, here, ACCEPT_KEYS))
        for name in ("reason", "owner", "expires"):
            reader.text(fields, name, here)
        if (verdict := reader.text(fields, "verdict", here)) == "refuted":
            reader.add("contract_accept_refuted", "a refuted obligation cannot be waived", f"{here}.verdict")
        elif verdict and verdict not in ACCEPTED:
            reader.add("invalid_value", f"{verdict!r} is not one of {', '.join(ACCEPTED)}", f"{here}.verdict")
        if (platform := reader.text(fields, "platform", here)) and blocks and platform not in blocks:
            reader.add("contract_unbound_name", f"the rule has no {platform!r} block", f"{here}.platform")
        if (obligation := reader.text(fields, "obligation", here)) and _same(obligation) not in obligations:
            reader.add("contract_unbound_name", "is no `ensures` entry and no implied obligation", f"{here}.obligation")


def _block(reader: _Reader, block: yaml.Node, path: str, gaps: set[str], contract: bool) -> set[str]:
    """The labels a platform block declares."""
    fields = {name: reader.mapping(node, f"{path}.contract.{name}") for name, node in reader.mapping(_get(block, "contract"), f"{path}.contract", BLOCK_KEYS)}
    labels = {name for name, _ in fields.get("labels", [])}
    tunings = [(name, f"{path}.contract.tuning.{name}") for name, _ in fields.get("tuning", [])]
    query = _get(block, "query")
    if contract and isinstance(query, yaml.ScalarNode):
        for key, colon, rest in COMMENT_KEY.findall(query.value):
            if key not in COMMENTS or not colon:
                reader.add("contract_syntax", f"a comment key is `@label:`, `@assert:` or `@tuning:`, not `@{key}{colon}`", f"{path}.query")
            elif key == "label":
                labels.add(rest.strip())
            elif key == "tuning":
                tunings.append((rest.strip(), f"{path}.query"))
    for name, node in fields.get("asserts", []):
        reader.formula(node, f"{path}.contract.asserts.{name}")
        if name not in labels:
            reader.add("contract_unbound_name", f"no label {name!r} in this block", f"{path}.contract.asserts.{name}")
    for name, here in tunings:
        if name not in gaps:
            reader.add("exclusion_undeclared", f"no false positive is named {name!r}", here)
    return labels


def check(text: str) -> list[CheckError]:
    """The problems of the contract in a rule's YAML text, in reading order."""
    reader = _Reader()
    try:
        root = yaml.compose(text, Loader=_Loader)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        reader.add("contract_syntax", f"not YAML at line {mark.line + 1 if mark else '?'}: a formula that starts with a sign or holds `: ` needs a `|` block", "")
        return reader.errors
    contract = _get(root, "rule", "contract")
    path = "rule.contract"
    parts = dict(reader.mapping(contract, path, CONTRACT_KEYS))

    taken: set[str] = set()
    for name, node in reader.mapping(parts.get("context"), f"{path}.context"):
        if name in STD or name in FIELD_ROOTS or name in KEYWORDS:
            reader.add("contract_name_taken", f"{name!r} is a standard name, a field root or a keyword", f"{path}.context.{name}")
        if not isinstance(node, yaml.ScalarNode) or not re.match(r"[A-Z]\w*(<.+>)?\Z", str(node.value)):
            reader.add("contract_syntax", "must be a type, such as `Set<String>`", f"{path}.context.{name}")
        taken.add(name)
    for here, formula in _definitions(reader, parts.get("spec"), f"{path}.spec", taken, values=True):
        _circular(reader, formula, here)
    for here, node in reader.items(parts.get("requires"), f"{path}.requires"):
        _circular(reader, reader.formula(node, here), here)
    _assume(reader, parts.get("assume"), f"{path}.assume")
    obligations = set(IMPLIED)
    for here, node in reader.items(parts.get("ensures"), f"{path}.ensures"):
        formula = reader.formula(node, here)
        _circular(reader, formula, here)
        obligations.add(_same(formula))

    gaps: set[str] = set()
    for kind in ("false_positives", "blind_spots"):
        for here, item in reader.items(_get(root, "rule", "fidelity", kind), f"rule.fidelity.{kind}"):
            name, when = _get(item, "name"), _get(item, "when")
            if kind == "false_positives" and name is not None:
                gaps.add(str(name.value).strip())
            if when is not None:
                reader.formula(when, f"{here}.when")

    labels: set[str] = set()
    blocks = reader.mapping(_get(root, "rule", "detection"), "rule.detection")
    for platform, block in blocks:
        labels |= _block(reader, block, f"rule.detection.{platform}", gaps, contract is not None)
    _accept(reader, parts.get("accept"), f"{path}.accept", obligations, {platform for platform, _ in blocks})

    proof = dict(reader.mapping(parts.get("proof"), f"{path}.proof", PROOF_KEYS))
    for _ in _definitions(reader, proof.get("lemmas"), f"{path}.proof.lemmas", taken, values=False):
        pass
    for name, node in reader.mapping(proof.get("by"), f"{path}.proof.by"):
        reader.formula(node, f"{path}.proof.by.{name}")
        if _same(name) not in obligations:
            reader.add("contract_unbound_name", "is no `ensures` entry and no implied obligation", f"{path}.proof.by.{name}")
    for name, node in reader.mapping(proof.get("invariants"), f"{path}.proof.invariants"):
        reader.formula(node, f"{path}.proof.invariants.{name}")
        if name not in labels:
            reader.add("contract_unbound_name", f"no label {name!r} in any query", f"{path}.proof.invariants.{name}")
    return reader.errors
