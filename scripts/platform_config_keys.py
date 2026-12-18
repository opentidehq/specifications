"""Check the `[platform]` tables of the repository's TOML examples.

A platform file (`.opentide/configurations/platforms/<id>.toml`) has a
`[platform]` table that takes `enabled`, `name` and `description` and no other
key (specs/platforms/index.md, "The `[platform]` table"). opentide reads the
table with `deny_unknown_fields`, so an example that carries `identifier`,
`subschema` or `flags` is a file opentide refuses to load.

This is a static key allowlist. It does not build or call opentide: it reads
every fenced `toml` block of a spec or RFC and every `.toml` fixture, and
reports any key under `[platform]`, and any `[platform.<name>]` table, that
the list does not name.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Source of truth in opentide: `PlatformIdentity`,
# crates/opentide-schema/src/configuration/models.rs (deny_unknown_fields).
PLATFORM_KEYS = frozenset({"enabled", "name", "description"})

_FENCE = re.compile(r"^```toml[ \t]*\n(.*?)^```[ \t]*$", re.S | re.M)
_TABLE = re.compile(r"^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$")
_KEY = re.compile(r"^\s*([A-Za-z0-9_-]+|\"[^\"]*\"|'[^']*')\s*=")


def platform_table_findings(text: str) -> list[tuple[int, str]]:
    """Return `(line, message)` for each disallowed key or subtable under `[platform]`."""
    findings: list[tuple[int, str]] = []
    in_platform = False
    for number, line in enumerate(text.splitlines(), start=1):
        table = _TABLE.match(line)
        if table:
            name = table.group(2)
            in_platform = table.group(1) == "[" and name == "platform"
            if name.startswith("platform.") or (table.group(1) == "[[" and name == "platform"):
                findings.append((number, f"table [{name}] is not a [platform] table"))
            continue
        if not in_platform:
            continue
        key = _KEY.match(line)
        if key:
            name = key.group(1).strip("\"'")
            if name not in PLATFORM_KEYS:
                findings.append((number, f"unknown [platform] key {name!r}"))
    return findings


def _markdown_blocks(path: Path) -> list[tuple[int, str]]:
    """Each fenced toml block of a markdown file with the line its body starts on."""
    text = path.read_text(encoding="utf-8")
    blocks = []
    for match in _FENCE.finditer(text):
        start = text.count("\n", 0, match.start(1)) + 1
        blocks.append((start, match.group(1)))
    return blocks


def check_platform_config_keys(root: Path = ROOT) -> list[str]:
    """Errors for every TOML example under specs/, rfcs/ and fixtures/ with a bad `[platform]` key."""
    errors: list[str] = []
    for directory in ("specs", "rfcs"):
        for path in sorted((root / directory).rglob("*.md")):
            for start, body in _markdown_blocks(path):
                for line, message in platform_table_findings(body):
                    errors.append(f"{path.relative_to(root)}:{start + line - 1}: {message}")
    for path in sorted((root / "fixtures").rglob("*.toml")):
        text = path.read_text(encoding="utf-8")
        for line, message in platform_table_findings(text):
            errors.append(f"{path.relative_to(root)}:{line}: {message}")
    return errors
