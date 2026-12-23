"""Tag the state of `main` that a push created (GOVERNANCE.md, "Tags").

    python3 scripts/tag_release.py           # print what would be tagged
    python3 scripts/tag_release.py --push    # create the tag and push it (CI, `ci.yml`)

A tag is `spec-YYYY.MM.DD.N`: the commit's UTC date, and a number that counts that day's tags from 1.
HEAD gets one when the content an implementation follows (`CONTENT`) differs from the last tag's.
A tag is never moved: the push is not forced, so a name that is taken on the remote fails the run.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
#: What an implementation follows. Proposals, governance, the changelog and tooling are not in it.
CONTENT = ("specs", "vocabularies", "schemas", "fixtures", "conformance.md")
TAG = re.compile(r"spec-(\d{4})\.(\d{2})\.(\d{2})\.([1-9]\d*)")
IDENTITY = (
    "-c",
    "user.name=github-actions[bot]",
    "-c",
    "user.email=41898282+github-actions[bot]@users.noreply.github.com",
)


def git(root: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"git {' '.join(args)}: {done.stderr.strip()}")
    return done.stdout.strip()


def tag_key(tag: str) -> tuple[int, ...]:
    """The order of tags: the tenth of a day comes after the ninth."""
    match = TAG.fullmatch(tag)
    if match is None:
        raise ValueError(f"not a specifications tag: {tag}")
    return tuple(int(part) for part in match.groups())


def spec_tags(root: Path, *args: str) -> list[str]:
    """The tags of the scheme that `git tag ARGS` lists, oldest first."""
    return sorted((t for t in git(root, "tag", *args).splitlines() if TAG.fullmatch(t)), key=tag_key)


def next_tag(root: Path) -> tuple[str | None, str]:
    """The tag HEAD is to get, or None, and the reason."""
    if git(root, "rev-parse", "--is-shallow-repository") == "true":
        raise SystemExit("a shallow clone does not have every tag: fetch the whole history first")
    if containing := spec_tags(root, "--contains", "HEAD"):
        return None, f"HEAD is already in {containing[0]}"
    if earlier := spec_tags(root, "--merged", "HEAD"):
        last = earlier[-1]
        if not git(root, "diff", "--name-only", f"refs/tags/{last}", "HEAD", "--", *CONTENT):
            return None, f"no specification content changed since {last}"
        reason = f"specification content changed since {last}"
    else:
        reason = "the first tag"
    committed = datetime.fromtimestamp(int(git(root, "show", "-s", "--format=%ct", "HEAD")), timezone.utc)
    day = f"spec-{committed:%Y.%m.%d}"
    numbers = [tag_key(tag)[-1] for tag in spec_tags(root) if tag.startswith(f"{day}.")]
    return f"{day}.{max(numbers, default=0) + 1}", reason


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description="Tag the state of main at HEAD.")
    parser.add_argument("--push", action="store_true", help="create the tag and push it to origin")
    args = parser.parse_args(argv)
    tag, reason = next_tag(root)
    if tag is None:
        print(f"No tag: {reason}.")
        return 0
    print(f"{tag}: {reason}.")
    if args.push:
        message = f"{tag}\n\nA state of main, not a version: each spec carries its own."
        git(root, *IDENTITY, "tag", "--annotate", "--message", message, tag, "HEAD")
        git(root, "push", "origin", f"refs/tags/{tag}")
        print(f"Pushed {tag}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
