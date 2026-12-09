"""The tools over MCP and the page's routes, on a temp data folder with a
recording AGI: scans, events, hook verdicts, the baseline and status."""

import json
import tempfile
import time
import unittest
from pathlib import Path

import main
from kit import RecordingAgi
from kit.testing import Client, config, tool_problems
from tests import fakes

HERE = Path(__file__).resolve().parent.parent
TOOLS = ["scan_path", "scan_git_history", "scan_text", "redact_text", "check_message", "add_to_baseline",
         "list_baseline", "install_precommit", "remove_precommit", "get_status", "get_job", "cancel_job"]


class Base(unittest.TestCase):
    settings = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.agi = RecordingAgi()
        self.app = main.build(config(self.root, HERE, **self.settings), agi=self.agi)
        self.c = Client(self.app)
        self.keys = fakes.make()

    def tearDown(self):
        self.app.guard.store.db.close()
        self.tmp.cleanup()

    def project(self):
        p = self.root / "project"
        (p / "src").mkdir(parents=True)
        (p / "node_modules" / "lib").mkdir(parents=True)
        (p / ".env").write_text("STRIPE_SECRET=" + self.keys["stripe-live-secret"] + "\nDEBUG=true\n", encoding="utf-8")
        (p / "src" / "config.py").write_text('GITHUB = "' + self.keys["github-pat"] + '"\nNAME = "demo"\n', encoding="utf-8")
        (p / "src" / "clean.py").write_text("print('hello')\n", encoding="utf-8")
        (p / "node_modules" / "lib" / "x.js").write_text('k="' + self.keys["npm-token"] + '"', encoding="utf-8")
        (p / "logo.png").write_bytes(b"\x89PNG" + self.keys["google-api-key"].encode())
        (p / "blob.txt").write_bytes(b"\x00\x01" + self.keys["google-api-key"].encode())
        return p


class Contract(Base):
    def test_tool_list(self):
        self.assertEqual([t["name"] for t in self.c.rpc("tools/list")["tools"]], TOOLS)
        self.assertEqual(tool_problems(self.app), [])

    def test_read_only_flags(self):
        flags = {t.name: t.read_only for t in self.app.tools}
        for name in ("scan_text", "redact_text", "check_message", "list_baseline", "get_status"):
            self.assertTrue(flags[name], name)
        self.assertEqual([t.name for t in self.app.tools if t.destructive], ["remove_precommit"])


class ScanPath(Base):
    def test_finds_secrets_and_skips_the_rest(self):
        text = self.c.text("scan_path", {"path": str(self.project())})
        self.assertIn("2 secrets", text)
        self.assertIn("stripe-live-secret".replace("-", " ").split()[0].title(), text)
        self.assertIn("src/config.py:1", text)
        for secret in self.keys.values():
            self.assertNotIn(secret, text)
        self.assertNotIn("node_modules", text)
        self.assertIn("1 skipped", text)
        events = self.agi.events
        self.assertEqual([e["type"] for e in events], ["secret_found", "secret_found"])
        self.assertTrue(all(len(e["key"]) == 16 for e in events))
        self.assertNotIn(self.keys["github-pat"], json.dumps(events))

    def test_rescan_does_not_repeat_events_and_drops_fixed(self):
        p = self.project()
        self.c.text("scan_path", {"path": str(p)})
        (p / ".env").write_text("DEBUG=true\n", encoding="utf-8")
        text = self.c.text("scan_path", {"path": str(p)})
        self.assertIn("1 secret ", text)
        self.assertEqual(len(self.agi.events), 2)
        self.assertEqual(self.app.guard.store.count(), 1)

    def test_single_file(self):
        p = self.project()
        text = self.c.text("scan_path", {"path": str(p / "src" / "config.py")})
        self.assertIn("1 secret", text)

    def test_bad_path(self):
        self.assertIn("no file or folder", self.c.error("scan_path", {"path": str(self.root / "nope")}))
        self.assertIn("required", self.c.error("scan_path", {}))


class Text(Base):
    def test_scan_text(self):
        text = self.c.text("scan_text", {"text": "use " + self.keys["anthropic-api-key"] + " here"})
        self.assertIn("1 secret(s) found", text)
        self.assertIn("anthropic-api-key".split("-")[0].title(), text)
        self.assertNotIn(self.keys["anthropic-api-key"], text)
        self.assertIn("safe to send", self.c.text("scan_text", {"text": "nothing secret at all"}))
        self.assertEqual(self.agi.events, [])

    def test_redact_text(self):
        text = "token: " + self.keys["slack-bot-token"] + "\nok"
        self.assertEqual(self.c.text("redact_text", {"text": text}), "token: [REDACTED:slack-bot-token]\nok")

    def test_check_message_verdicts(self):
        blocked = json.loads(self.c.text("check_message", {"text": "deploy with " + self.keys["aws-access-key-id"]}))
        self.assertIn("block", blocked)
        self.assertNotIn(self.keys["aws-access-key-id"], blocked["block"])
        noted = json.loads(self.c.text("check_message", {"text": 'db_password = "' + fakes.rnd(14) + '"'}))
        self.assertEqual(list(noted), ["add"])
        self.assertEqual(json.loads(self.c.text("check_message", {"text": "hello there"})), {})
        tool = json.loads(self.c.text("check_message", {"tool": "write_file",
                                                        "args": json.dumps({"content": self.keys["npm-token"]})}))
        self.assertIn("block", tool)
        self.assertIn("text to check", self.c.error("check_message", {}))


class MediumBlocks(Base):
    settings = {"block_level": "medium"}

    def test_medium_blocks_when_set(self):
        got = json.loads(self.c.text("check_message", {"text": 'db_password = "' + fakes.rnd(14) + '"'}))
        self.assertIn("block", got)


class Baseline(Base):
    def test_accept_and_list(self):
        self.c.text("scan_path", {"path": str(self.project())})
        fp = self.app.guard.store.findings()[0]["fingerprint"]
        self.assertIn("Accepted", self.c.text("add_to_baseline", {"fingerprint": fp, "reason": "demo key"}))
        self.assertIn("Already accepted", self.c.text("add_to_baseline", {"fingerprint": fp}))
        listed = self.c.text("list_baseline")
        self.assertIn(fp, listed)
        self.assertEqual(self.app.guard.store.count(), 1)
        self.assertIn("not a fingerprint", self.c.error("add_to_baseline", {"fingerprint": "nope"}))

    def test_accepted_text_is_allowed(self):
        key = self.keys["sendgrid-api-key"]
        from app.detect.engine import fingerprint
        self.c.text("add_to_baseline", {"fingerprint": fingerprint("sendgrid-api-key", key)})
        self.assertEqual(json.loads(self.c.text("check_message", {"text": key})), {})
        self.assertIn("accepted", self.c.text("scan_text", {"text": key}))

    def test_empty(self):
        self.assertIn("empty", self.c.text("list_baseline"))


class Status(Base):
    def test_status(self):
        self.assertIn("Nothing found yet", self.c.text("get_status"))
        self.c.text("scan_path", {"path": str(self.project())})
        text = self.c.text("get_status", {"severity": "critical"})
        self.assertIn("2 open finding(s)", text)
        self.assertIn("Recent scans", text)
        self.assertIn("No scan", self.c.error("get_status", {"scan": "sdeadbeef"}))
        self.assertIn("must be one of", self.c.error("get_status", {"severity": "huge"}))

    def test_precommit_needs_a_repo(self):
        plain = self.root / "plain"
        plain.mkdir()
        self.assertIn("not", self.c.error("install_precommit", {"path": str(plain)}))
        self.assertIn("no folder", self.c.error("remove_precommit", {"path": str(self.root / "missing")}).lower())


class Page(Base):
    def test_page_and_assets(self):
        page = self.c.request("GET", "/ui/")
        self.assertEqual(page.status, 200)
        self.assertIn(b"static/app.js", page.body)
        self.assertIn(b"static/app.css", page.body)
        for path in ("/ui/static/app.js", "/ui/static/app.css", "/ui/kit/kit.js"):
            self.assertEqual(self.c.request("GET", path).status, 200, path)
        self.assertEqual(self.c.request("GET", "/ui/", key=None).status, 401)

    def test_routes(self):
        p = self.project()
        job = self.c.post("api/scan", {"path": str(p)})
        deadline = time.time() + 20
        while self.c.get("api/_kit/jobs/" + job["id"])["state"] not in ("done", "failed", "cancelled"):
            self.assertLess(time.time(), deadline)
            time.sleep(0.05)
        summary = self.c.get("api/summary")
        self.assertEqual(summary["total"], 2)
        self.assertGreaterEqual(summary["detector_count"], 50)
        rows = self.c.get("api/findings", severity="critical")["findings"]
        self.assertEqual(len(rows), 2)
        self.assertNotIn(self.keys["github-pat"], json.dumps(rows))
        self.assertEqual(self.c.get("api/findings", q="config.py")["total"], 1)
        checked = self.c.post("api/check", {"text": "x " + self.keys["openai-api-key"]})
        self.assertEqual(checked["redacted"], "x [REDACTED:openai-api-key]")
        self.assertIn("block", json.loads(checked["verdict"]))
        fp = rows[0]["fingerprint"]
        self.c.post("api/baseline", {"fingerprint": fp})
        self.assertEqual(self.c.get("api/baseline")["total"], 1)
        self.assertEqual(self.c.get("api/summary")["total"], 1)
        self.c.post("api/baseline/remove", {"fingerprint": fp})
        with self.assertRaises(AssertionError):
            self.c.post("api/baseline/remove", {"fingerprint": fp})
        self.assertEqual(self.c.get("api/repos")["repos"], [])
        with self.assertRaises(AssertionError):
            self.c.post("api/scan", {"path": str(self.root / "missing")})


class OwnRepo(unittest.TestCase):
    def test_this_module_holds_no_secret(self):
        from app.detect import engine
        from app.files import read_text, walk
        bad = []
        for path in walk(HERE, ["data"]):
            text, _ = read_text(path, 4 << 20)
            for hit in engine.scan(text or "", str(path.relative_to(HERE)), True):
                if hit.confidence != "low":
                    bad.append(f"{path.name}:{hit.line} {hit.detector}")
        self.assertEqual(bad, [])
