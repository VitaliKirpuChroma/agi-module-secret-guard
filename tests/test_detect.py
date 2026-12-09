"""The detection engine: every provider fake is found by the right detector,
validators, placeholders and entropy false positives are dropped, and
previews, fingerprints, redaction and the diff reader behave."""

import re
import unittest

from app.detect import checks, engine
from app.detect.diff import MARK, chunks
from tests import fakes


def found(text, path="app.py", entropy=True):
    return engine.scan(text, path, entropy)


class Library(unittest.TestCase):
    def test_has_fifty_plus_unique_detectors(self):
        ids = [d.id for d in engine.DETECTORS]
        self.assertGreaterEqual(len(ids), 50)
        self.assertEqual(len(ids), len(set(ids)))
        for d in engine.DETECTORS:
            self.assertIn(d.severity, engine.SEVERITY)
            self.assertIn(d.confidence, engine.CONFIDENCE)
            self.assertIn("s", d.regex.groupindex, d.id)

    def test_every_fake_is_found_by_its_detector(self):
        for detector, secret in fakes.make().items():
            with self.subTest(detector=detector):
                hits = found(f'value = "{secret}"\n' if "\n" not in secret else secret + "\n")
                self.assertTrue(hits, f"{detector} not found")
                self.assertEqual(hits[0].detector, detector)
                self.assertIn(hits[0].secret.strip(), secret)

    def test_github_checksum(self):
        token = fakes.github()
        hit = found(f"t = '{token}'")[0]
        self.assertEqual(hit.note, "checksum verified")
        self.assertEqual(hit.confidence, "high")
        broken = token[:-1] + ("A" if token[-1] != "A" else "B")
        self.assertIn("does not match", found(f"t = '{broken}'")[0].note)

    def test_aws_pair_and_secret_key(self):
        keys = fakes.make()
        secret = fakes.rnd(40, fakes.ALNUM + "/+")
        hits = found(f"aws_access_key_id = {keys['aws-access-key-id']}\naws_secret_access_key = {secret}\n")
        self.assertEqual([h.detector for h in hits], ["aws-access-key-id", "aws-secret-access-key"])
        self.assertEqual(hits[1].line, 2)

    def test_jwt_must_parse(self):
        self.assertEqual(found("tok = eyJ" + "notjson12345.eyJ" + "alsonotjson1.abcdefghijklmnop12", entropy=False), [])

    def test_private_key_spans_lines(self):
        pem = fakes.make()["private-key"]
        hits = found("# config\n\nkey = '''\n" + pem + "\n'''\n")
        self.assertEqual(hits[0].detector, "private-key")
        self.assertEqual(hits[0].line, 4)
        self.assertEqual(found("-----BEGIN RSA " + "PRIVATE KEY-----\n...\n-----END RSA " + "PRIVATE KEY-----"), [])

    def test_service_account_json(self):
        doc = '{"type": "service_account", "project_id": "p", "private_key_id": "%s"}' % fakes.rnd(40, "0123456789abcdef")
        self.assertIn("gcp-service-account", [h.detector for h in found(doc, "sa.json")])
        self.assertNotIn("gcp-service-account", [h.detector for h in found(doc.replace("service_account", "user"), "sa.json")])

    def test_connection_url(self):
        pw = fakes.rnd(14)
        hit = found(f'DB = "postgres://app:{pw}@db.internal:5432/main"')[0]
        self.assertEqual((hit.detector, hit.secret, hit.confidence), ("connection-url-password", pw, "high"))
        self.assertEqual(found('DB = "postgres://app:${DB_PASSWORD}@db/x"'), [])

    def test_env_and_password_assignment(self):
        hits = found("API_TOKEN=" + fakes.rnd(28) + "\n", ".env")
        self.assertEqual(hits[0].detector, "env-secret")
        hits = found('db_password = "' + fakes.rnd(12) + '"')
        self.assertEqual(hits[0].detector, "password-assignment")
        self.assertEqual(hits[0].confidence, "medium")


class FalsePositives(unittest.TestCase):
    def test_placeholders(self):
        texts = [
            "aws_access_key_id = AKIA" + "IOSFODNN7EXAMPLE",
            'api_key = "your-api-key-here"',
            'stripe = "sk_' + 'live_' + 'x' * 24 + '"',
            'password = "changeme"',
            'password = "${DB_PASSWORD}"',
            "password: <your password>",
            "SECRET_KEY=replace-me-please",
            'token = "' + "0123456789" * 3 + '"',
        ]
        for text in texts:
            with self.subTest(text=text):
                self.assertEqual(found(text), [])

    def test_entropy_finds_random_near_secret_words(self):
        value = fakes.rnd(32)
        hits = found(f'internal_signing = "{value}"')
        self.assertEqual([(h.detector, h.confidence) for h in hits], [("high-entropy", "low")])

    def test_entropy_skips_known_non_secrets(self):
        cases = [
            ('token_id = "123e4567-e89b-12d3-a456-426614174000"', "app.py"),
            ('"integrity": "sha512-' + fakes.rnd(80, fakes.ALNUM + "+/") + '=="', "app.json"),
            ('"resolved_key": "' + fakes.rnd(40) + '"', "package-lock.json"),
            ('auth_hash = "' + fakes.rnd(64, "0123456789abcdef") + '"', "app.py"),
            ('secret_value = "' + fakes.rnd(32) + '"', "tests/fixtures/data.py"),
            ("auth = getUserAuthenticationTokenFromSessionStore()", "app.py"),
            ("key = src/components/HeaderMenu/index.ts", "app.py"),
        ]
        for text, path in cases:
            with self.subTest(text=text, path=path):
                self.assertEqual(found(text, path), [])

    def test_generic_findings_in_fixtures_are_low(self):
        hits = found('db_password = "' + fakes.rnd(14) + '"', "tests/test_db.py")
        self.assertEqual(hits[0].confidence, "low")

    def test_allow_marker(self):
        secret = fakes.make()["stripe-live-secret"]
        self.assertEqual(found(f'k = "{secret}"  # secret-guard: allow'), [])
        self.assertEqual(found(f'k = "{secret}"  # pragma: allowlist secret'), [])


class Output(unittest.TestCase):
    def test_preview_and_fingerprint(self):
        secret = fakes.make()["npm-token"]
        self.assertEqual(engine.preview(secret), secret[:4] + "..." + secret[-2:])
        fp = engine.fingerprint("npm-token", secret)
        self.assertRegex(fp, r"^[0-9a-f]{16}$")
        self.assertEqual(fp, engine.fingerprint("npm-token", secret))
        self.assertNotEqual(fp, engine.fingerprint("github-pat", secret))
        self.assertEqual(engine.preview("abc"), "...")

    def test_redact(self):
        keys = fakes.make()
        text = f"a={keys['github-pat']}\nb={keys['google-api-key']}\nplain text"
        out = engine.redact(text, found(text))
        self.assertEqual(out, "a=[REDACTED:github-pat]\nb=[REDACTED:google-api-key]\nplain text")

    def test_shannon(self):
        self.assertEqual(checks.shannon("aaaa"), 0)
        self.assertAlmostEqual(checks.shannon("abcd"), 2.0)


class Diff(unittest.TestCase):
    def test_reads_added_lines_with_numbers(self):
        patch = [
            MARK + "abc123\x1f2026-01-02T03:04:05+00:00\x1fAda",
            "diff --git a/app.py b/app.py", "index 1..2 100644", "--- a/app.py", "+++ b/app.py",
            "@@ -3,0 +4,2 @@", "+one", "++ two", "@@ -10 +12 @@", "-old", "+three",
            "diff --git a/gone.txt b/gone.txt", "deleted file mode 100644", "--- a/gone.txt", "+++ /dev/null", "@@ -1 +0,0 @@", "-x",
        ]
        got = list(chunks(patch))
        self.assertEqual(len(got), 1)
        c = got[0]
        self.assertEqual((c.commit, c.date[:10], c.path), ("abc123", "2026-01-02", "app.py"))
        self.assertEqual(c.text, "one\n+ two\nthree")
        self.assertEqual(c.numbers, [4, 5, 12])


class Speed(unittest.TestCase):
    def test_a_megabyte_is_quick(self):
        import time
        block = "\n".join(f"line {i} = value_{i} # nothing here" for i in range(20000))
        start = time.time()
        found(block)
        self.assertLess(time.time() - start, 5)
        self.assertTrue(re.search("nothing", block))
