"""Tags name states of `main`: the rule of GOVERNANCE.md, "Tags", and the job that applies it."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import tag_release

ROOT = Path(__file__).resolve().parents[1]
#: No setting of the machine (a signing key, a template) reaches the test repositories.
ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}


class TagRelease(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        environment = mock.patch.dict(os.environ, ENV)
        environment.start()
        self.addCleanup(environment.stop)
        self.origin = Path(scratch.name) / "origin.git"
        self.repo = Path(scratch.name) / "repo"
        subprocess.run(["git", "init", "-q", "--bare", str(self.origin)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.repo)], check=True)
        self.git("remote", "add", "origin", str(self.origin))

    def git(self, *args: str) -> str:
        return tag_release.git(self.repo, *args)

    def commit(self, path: str, date: str) -> str:
        file = self.repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        with file.open("a", encoding="utf-8") as handle:
            handle.write(f"{date}\n")
        self.git("add", "-A")
        with mock.patch.dict(os.environ, {"GIT_COMMITTER_DATE": date}):
            self.git("commit", "-q", "-m", path)
        return self.git("rev-parse", "HEAD")

    def run_push(self) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(tag_release.main(["--push"], self.repo), 0)
        return out.getvalue()

    def pushed(self) -> dict[str, str]:
        lines = tag_release.git(
            self.origin, "for-each-ref", "--format=%(refname:short) %(*objectname)", "refs/tags"
        ).splitlines()
        return dict(line.split(" ") for line in lines)

    def test_two_states_of_one_day_get_two_tags(self) -> None:
        first = self.commit("specs/rule-1.0.md", "2026-12-23T08:00:00Z")
        self.run_push()
        second = self.commit("vocabularies/tlp.vocab.toml", "2026-12-23T09:00:00Z")
        self.run_push()
        third = self.commit("conformance.md", "2026-12-24T09:00:00Z")
        self.run_push()
        self.assertEqual(
            self.pushed(),
            {"spec-2026.12.23.1": first, "spec-2026.12.23.2": second, "spec-2026.12.24.1": third},
        )

    def test_the_date_is_utc(self) -> None:
        self.commit("specs/a.md", "2026-12-24T01:00:00+02:00")
        self.assertEqual(tag_release.next_tag(self.repo)[0], "spec-2026.12.23.1")

    def test_the_tenth_of_a_day_follows_the_ninth(self) -> None:
        for n in range(1, 11):
            self.commit("specs/a.md", "2026-12-23T08:00:00Z")
            self.git("tag", f"spec-2026.12.23.{n}")
        self.commit("CHANGELOG.md", "2026-12-23T09:00:00Z")
        self.assertIn("since spec-2026.12.23.10", tag_release.next_tag(self.repo)[1])
        self.commit("specs/a.md", "2026-12-23T10:00:00Z")
        self.assertEqual(tag_release.next_tag(self.repo)[0], "spec-2026.12.23.11")

    def test_a_push_without_specification_content_gets_none(self) -> None:
        self.commit("specs/a.md", "2026-12-23T08:00:00Z")
        self.run_push()
        self.commit("rfcs/0001.md", "2026-12-23T09:00:00Z")
        self.assertIn("No tag: no specification content changed", self.run_push())
        self.assertEqual(list(self.pushed()), ["spec-2026.12.23.1"])

    def test_a_second_run_and_a_late_run_of_an_older_push_get_none(self) -> None:
        older = self.commit("specs/a.md", "2026-12-23T08:00:00Z")
        self.commit("specs/b.md", "2026-12-23T09:00:00Z")
        self.run_push()
        self.assertIn("No tag: HEAD is already in", self.run_push())
        self.git("checkout", "-q", older)
        self.assertIn("No tag: HEAD is already in", self.run_push())
        self.assertEqual(len(self.pushed()), 1)

    def test_a_name_taken_on_the_remote_is_not_moved(self) -> None:
        first = self.commit("specs/a.md", "2026-12-23T08:00:00Z")
        self.run_push()
        self.git("tag", "-d", "spec-2026.12.23.1")
        self.commit("specs/a.md", "2026-12-23T09:00:00Z")
        with self.assertRaises(SystemExit):
            self.run_push()
        self.assertEqual(self.pushed(), {"spec-2026.12.23.1": first})

    def test_other_tags_do_not_count(self) -> None:
        self.commit("specs/a.md", "2026-12-23T08:00:00Z")
        for tag in ("v1", "spec-2026.12.23", "spec-2026.12.23.0", "spec-2026.12.23.7-draft"):
            self.git("tag", tag)
        self.assertEqual(tag_release.next_tag(self.repo), ("spec-2026.12.23.1", "the first tag"))

    def test_a_shallow_clone_is_refused(self) -> None:
        self.commit("specs/a.md", "2026-12-23T08:00:00Z")
        self.commit("specs/a.md", "2026-12-23T09:00:00Z")
        shallow = self.repo.parent / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", self.repo.as_uri(), str(shallow)], check=True)
        with self.assertRaisesRegex(SystemExit, "shallow"):
            tag_release.next_tag(shallow)


class TagJob(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))

    def test_it_tags_only_a_checked_state_of_main(self) -> None:
        job = self.workflow["jobs"]["tag"]
        self.assertEqual(job["needs"], "validate")
        self.assertIn("github.ref == 'refs/heads/main'", job["if"])
        self.assertIn("github.event_name != 'pull_request'", job["if"])
        self.assertEqual(job["steps"][0]["with"]["fetch-depth"], 0)

    def test_only_it_may_write(self) -> None:
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertEqual(self.workflow["jobs"]["tag"]["permissions"], {"contents": "write"})
        self.assertNotIn("permissions", self.workflow["jobs"]["validate"])

    def test_the_content_exists(self) -> None:
        for path in tag_release.CONTENT:
            self.assertTrue((ROOT / path).exists(), path)


if __name__ == "__main__":
    unittest.main()
