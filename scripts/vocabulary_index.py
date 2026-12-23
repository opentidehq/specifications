#!/usr/bin/env python3
"""Generate vocabularies/index.json from the vocabularies and the pin manifests (RFC 0009).

    python3 scripts/vocabulary_index.py           # write it
    python3 scripts/vocabulary_index.py --check   # exit 1 when it is stale

The index holds metadata, counts and bindings, never the keys themselves. It carries no commit and
no date, so the same tree always gives the same bytes. validate.py fails when it is stale.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

from vocabulary_format import CONTRACT_PATTERN, ROOT, VOCAB_DIR, VOCAB_SUFFIX, key_stages, stage_ids

PINS_DIR = ROOT / "schemas" / "pins"
INDEX_NAME = "index.json"
GENERATED_BY = "scripts/vocabulary_index.py"


def _contracts(keys: list[dict[str, Any]]) -> list[str]:
    """Every contract line a key opens, by entering (``version``) or leaving (``removed``)."""
    lines = {str(entry[attr]) for entry in keys for attr in ("version", "removed") if entry.get(attr)}
    return sorted(
        (line for line in lines if CONTRACT_PATTERN.fullmatch(line)),
        key=lambda line: tuple(int(part) for part in line.split(".")),
    )


def _vocabulary(path: Path) -> dict[str, Any]:
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    keys = doc.get("keys") or []
    scoped = doc.get("scoped") is True
    return {
        "field": doc["field"],
        "file": path.name,
        "name": doc["name"],
        "key": doc.get("key", "name"),
        "scoped": scoped,
        "stages": stage_ids(doc),
        "contracts": _contracts(keys),
        "key_count": len(keys),
        "value_count": sum(len(key_stages(entry)) for entry in keys) if scoped else len(keys),
        "deprecated": doc.get("deprecated"),
    }


def build_index(vocab_dir: Path = VOCAB_DIR, pins_dir: Path = PINS_DIR) -> dict[str, Any]:
    vocabularies = sorted(
        (_vocabulary(path) for path in vocab_dir.glob(f"*{VOCAB_SUFFIX}")),
        key=lambda item: item["field"],
    )
    scoped = {item["field"]: item["scoped"] for item in vocabularies}
    bindings: dict[str, dict[str, Any]] = {}
    for path in sorted(pins_dir.glob("*.toml")):
        for revision, pins in tomllib.loads(path.read_text(encoding="utf-8")).items():
            if not isinstance(pins, dict):
                continue
            bindings[revision] = {
                field_path: {
                    "contract": contract,
                    "scoped": scoped[contract.split("::", 1)[0]],
                }
                for field_path, contract in sorted(pins.items())
            }
    return {
        "generated_by": GENERATED_BY,
        "count": len(vocabularies),
        "vocabularies": vocabularies,
        "bindings": dict(sorted(bindings.items())),
    }


def render_index(index: dict[str, Any]) -> str:
    return json.dumps(index, indent=2, ensure_ascii=False) + "\n"


def check_index(vocab_dir: Path = VOCAB_DIR, pins_dir: Path = PINS_DIR) -> list[str]:
    """Whether the committed index is what the tree generates."""
    path = vocab_dir / INDEX_NAME
    try:
        expected = render_index(build_index(vocab_dir, pins_dir))
    except (KeyError, AttributeError, TypeError, tomllib.TOMLDecodeError) as exc:
        # The vocabulary or pin at fault has its own error; the index cannot be built from it.
        return [f"vocabularies/{INDEX_NAME}: cannot be generated ({type(exc).__name__}: {exc})"]
    if not path.is_file():
        return [f"vocabularies/{INDEX_NAME} is missing: run python3 {GENERATED_BY}"]
    if path.read_bytes() != expected.encode("utf-8"):
        return [f"vocabularies/{INDEX_NAME} is stale: run python3 {GENERATED_BY}"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate vocabularies/index.json.")
    parser.add_argument("--check", action="store_true", help="exit 1 when the index is stale")
    if parser.parse_args(argv).check:
        errors = check_index()
        print("\n".join(errors) or f"vocabularies/{INDEX_NAME} is up to date", file=sys.stderr)
        return 1 if errors else 0
    path = VOCAB_DIR / INDEX_NAME
    path.write_bytes(render_index(build_index()).encode("utf-8"))
    print(f"wrote {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
