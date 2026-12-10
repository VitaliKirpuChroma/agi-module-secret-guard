"""Git: the history scan on a temp repo, the clear error without git, and
the pre-commit hook (blocks, passes clean commits, honours the repo's
baseline file, chains a foreign hook, removes cleanly). Skipped without git."""

import py_compile
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

import main
from app.detect.engine import fingerprint
from app.gitcli import Git
from app.precommit import CHAINED, SCRIPT, hook_script
from kit import RecordingAgi
from kit.testing import Client, config
from tests import fakes

HERE = Path(__file__).resolve().parent.parent
HAVE_GIT = bool(shutil.which("git"))


class Script(unittest.TestCase):
    def test_hook_script_is_standalone_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / SCRIPT
            text = hook_script(["0123abcd0123abcd"], "high")
            path.write_text(text, encoding="utf-8")
            py_compile.compile(str(path), doraise=True)
            self.assertNotIn("from .", text)
            self.assertIn('"0123abcd0123abcd"', text)
            module = types.ModuleType("sg_hook_test")
            sys.modules["sg_hook_test"] = module
            try:
                exec(compile(text, str(path), "exec"), module.__dict__)
                hits = module.scan("k = '" + fakes.make()["npm-token"] + "'", "a.py")
                self.assertEqual(hits[0].detector, "npm-token")
            finally:
                del sys.modules["sg_hook_test"]


class NoGit(unittest.TestCase):
    def test_clear_error_without_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = main.build(config(Path(tmp), HERE), agi=RecordingAgi(), git=Git(program=""))
            text = Client(app).error("scan_git_history", {"path": tmp})
            self.assertIn("git is not installed", text)
            app.guard.store.db.close()


@unittest.skipUnless(HAVE_GIT, "git is not installed")
class GitBase(unittest.TestCase):
    def setUp(self):
        self.box = fakes.GitSandbox()
        self.agi = RecordingAgi()
        self.app = main.build(config(self.box.root / "module", HERE), agi=self.agi)
        self.c = Client(self.app)
        self.keys = fakes.make()

    def tearDown(self):
        self.app.guard.store.db.close()
        self.box.close()


class History(GitBase):
    def test_finds_a_secret_deleted_since(self):
        repo = self.box.repo()
        self.assertEqual(self.box.commit(repo, {"README.md": "# demo\n"}, "first").returncode, 0)
        self.box.commit(repo, {"src/settings.py": 'TOKEN = "' + self.keys["gitlab-pat"] + '"\n'}, "add settings")
        self.box.commit(repo, {"src/settings.py": "TOKEN = None\n"}, "remove token")
        self.assertNotIn(self.keys["gitlab-pat"], (repo / "src" / "settings.py").read_text())
        text = self.c.text("scan_git_history", {"path": str(repo)})
        self.assertIn("3 commits", text)
        self.assertIn("1 secret", text)
        self.assertIn("src/settings.py:1 @", text)
        self.assertNotIn(self.keys["gitlab-pat"], text)
        row = self.app.guard.store.findings()[0]
        self.assertEqual(len(row["commit_id"]), 40)
        self.assertRegex(row["author_date"], r"^\d{4}-\d\d-\d\dT")
        self.assertEqual(self.agi.types(), ["secret_found"])

    def test_empty_repo_and_not_a_repo(self):
        repo = self.box.repo("empty")
        self.assertIn("no secrets", self.c.text("scan_git_history", {"path": str(repo)}))
        plain = self.box.root / "plain"
        plain.mkdir()
        self.assertIn("not inside a git repository", self.c.error("scan_git_history", {"path": str(plain)}))


class Precommit(GitBase):
    def test_blocks_then_passes_then_removes(self):
        repo = self.box.repo()
        self.box.commit(repo, {"README.md": "# demo\n"}, "first")
        self.assertIn("hook is on", self.c.text("install_precommit", {"path": str(repo)}))
        hooks = repo / ".git" / "hooks"
        self.assertTrue((hooks / "pre-commit").exists() and (hooks / SCRIPT).exists())
        key = self.keys["stripe-live-secret"]
        done = self.box.commit(repo, {"pay.py": 'STRIPE = "' + key + '"\n'}, "add payments")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        err = done.stderr.decode(errors="replace")
        self.assertIn("secret-guard: commit blocked", err)
        self.assertIn("pay.py:1", err)
        self.assertNotIn(key, err)
        self.box.git(repo, "reset", "-q")
        self.assertEqual(self.box.commit(repo, {"pay.py": "STRIPE = None\n"}, "clean").returncode, 0)
        (repo / ".secret-guard-baseline").write_text(fingerprint("stripe-live-secret", key) + "  demo key\n", encoding="utf-8")
        self.assertEqual(self.box.commit(repo, {"pay.py": 'STRIPE = "' + key + '"\n'}, "accepted").returncode, 0)
        self.assertIn("installed", [r["state"] for r in self.c.get("api/repos")["repos"]])
        self.assertIn("removed", self.c.text("remove_precommit", {"path": str(repo)}))
        self.assertFalse((hooks / "pre-commit").exists() or (hooks / SCRIPT).exists())
        self.assertIn("not installed", self.c.error("remove_precommit", {"path": str(repo)}))

    def test_baseline_reaches_installed_hooks(self):
        repo = self.box.repo()
        self.c.text("install_precommit", {"path": str(repo)})
        key = self.keys["npm-token"]
        self.c.text("add_to_baseline", {"fingerprint": fingerprint("npm-token", key)})
        self.assertEqual(self.box.commit(repo, {"a.js": 'const t = "' + key + '"\n'}, "ok").returncode, 0)

    def test_foreign_hook_is_refused_or_chained(self):
        repo = self.box.repo()
        hooks = repo / ".git" / "hooks"
        hooks.mkdir(exist_ok=True)
        foreign = "#!/bin/sh\necho ran > \"$(git rev-parse --show-toplevel)/foreign-ran.txt\"\nexit 0\n"
        (hooks / "pre-commit").write_text(foreign, encoding="utf-8", newline="\n")
        (hooks / "pre-commit").chmod(0o755)
        self.assertIn("chain=true", self.c.error("install_precommit", {"path": str(repo)}))
        self.assertEqual((hooks / "pre-commit").read_text(encoding="utf-8"), foreign)
        self.assertIn("own earlier hook runs first", self.c.text("install_precommit", {"path": str(repo), "chain": True}))
        self.assertTrue((hooks / CHAINED).exists())
        done = self.box.commit(repo, {"k.py": "K = '" + self.keys["github-pat"] + "'\n"}, "leak")
        self.assertNotEqual(done.returncode, 0)
        self.assertTrue((repo / "foreign-ran.txt").exists())
        self.assertIn("back in place", self.c.text("remove_precommit", {"path": str(repo)}))
        self.assertEqual((hooks / "pre-commit").read_text(encoding="utf-8"), foreign)
        self.assertIn("not Secret Guard's", self.c.error("remove_precommit", {"path": str(repo)}))


if __name__ == "__main__":
    unittest.main()
