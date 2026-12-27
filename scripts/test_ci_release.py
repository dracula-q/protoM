"""Regression checks for scripts/ci-release.sh (no real git commits or pushes)."""
from pathlib import Path
import json
import os
import subprocess
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ci-release.sh"
SHA = "a" * 40
OTHER = "b" * 40

# Standalone git shim: answers only the read-only commands used by `resolve`
# from a JSON fixture, so tests never create commits, tags, or network traffic.
FAKE_GIT = r"""#!/usr/bin/env python3
import fnmatch
import json
import os
import sys

args = sys.argv[1:]
if len(args) >= 2 and args[0] == "-C":
    args = args[2:]
with open(os.environ["FAKE_GIT_FIXTURE"], encoding="utf-8") as f:
    fixture = json.load(f)

if args == ["rev-parse", "--git-dir"]:
    if fixture.get("is_git", True):
        print(".git")
        raise SystemExit(0)
    raise SystemExit(128)

if len(args) == 3 and args[:2] == ["rev-parse", "--verify"] and args[2].endswith("^{commit}"):
    name = args[2][:-len("^{commit}")]
    if name in fixture.get("commits", []):
        print(name)
        raise SystemExit(0)
    raise SystemExit(128)

if len(args) == 3 and args[:2] == ["tag", "--list"]:
    pattern = args[2]
    for tag in sorted(t for t in fixture.get("tags", {}) if fnmatch.fnmatchcase(t, pattern)):
        print(tag)
    raise SystemExit(0)

if len(args) == 4 and args[:3] == ["rev-parse", "-q", "--verify"] and args[3].endswith("^{commit}"):
    ref = args[3][:-len("^{commit}")]
    if ref.startswith("refs/tags/"):
        tag = ref[len("refs/tags/"):]
        if tag in fixture.get("tags", {}):
            print(fixture["tags"][tag])
            raise SystemExit(0)
    raise SystemExit(1)

print("fake git: unsupported invocation: " + repr(args), file=sys.stderr)
raise SystemExit(2)
"""


class ResolveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        root = Path(cls._tmp.name)
        cls.bin = root / "bin"
        cls.bin.mkdir()
        fake_git = cls.bin / "git"
        fake_git.write_text(FAKE_GIT, encoding="utf-8")
        fake_git.chmod(0o755)
        cls.fixture = root / "fixture.json"

    def run_resolve(self, sha, *, tags=None, commits=None, is_git=True):
        self.fixture.write_text(json.dumps({
            "is_git": is_git,
            "commits": commits if commits is not None else [SHA, OTHER],
            "tags": tags or {},
        }), encoding="utf-8")
        env = dict(os.environ)
        env["PATH"] = str(self.bin) + os.pathsep + env.get("PATH", "")
        env["FAKE_GIT_FIXTURE"] = str(self.fixture)
        return subprocess.run(
            ["bash", str(SCRIPT), "resolve", sha],
            env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=20,
        )

    def assert_tag(self, tags, expected, *, sha=SHA, commits=None):
        proc = self.run_resolve(sha, tags=tags, commits=commits)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [expected])

    def test_first_release_ignores_legacy_tags(self):
        self.assert_tag({"v1.0": SHA, "v1.2": SHA, "v0.1.5": SHA}, "v1.0.0")
        self.assert_tag({}, "v1.0.0")

    def test_reuses_highest_tag_on_commit(self):
        self.assert_tag({
            "v1.0.0": SHA,
            "v1.0.2": OTHER,
            "v1.0.3": SHA,
            "v1.0.4": OTHER,
        }, "v1.0.3")

    def test_allocates_next_patch_when_tag_on_other_commit(self):
        self.assert_tag({"v1.0.0": OTHER, "v1.0.1": SHA}, "v1.0.1")
        self.assert_tag({"v1.0.0": OTHER}, "v1.0.1")

    def test_increments_numerically_and_ignores_invalid_names(self):
        self.assert_tag({
            "v1.0.0": OTHER,
            "v1.0.2": OTHER,
            "v1.0.10": OTHER,
            "v1.0.x": OTHER,
        }, "v1.0.11")
        self.assert_tag({"v1.0.010": OTHER}, "v1.0.11")

    def test_rejects_invalid_or_unknown_commit(self):
        proc = self.run_resolve("not-a-sha")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("invalid commit SHA", proc.stderr)
        self.assertEqual(proc.stdout, "")

        proc = self.run_resolve(SHA, commits=[OTHER])
        self.assertEqual(proc.returncode, 1)
        self.assertIn("commit not found in checkout", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_rejects_non_git_checkout(self):
        proc = self.run_resolve(SHA, is_git=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is not a git checkout", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_publish_notes_include_known_limitations(self):
        script = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("Known limitations:", script)
        self.assertIn("field measurements are still pending", script)
        self.assertIn("No independent cryptographic audit", script)


if __name__ == "__main__":
    unittest.main()
