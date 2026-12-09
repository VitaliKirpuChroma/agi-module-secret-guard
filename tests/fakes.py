"""Fake secrets built at run time (prefixes split so this repo never holds a
real-looking key), and a git sandbox that ignores the person's git config."""

import base64
import json
import os
import random
import string
import subprocess
import tempfile
from pathlib import Path

from app.detect.checks import github_checksum

ALNUM = string.ascii_letters + string.digits
R = random.Random(20261210)


def rnd(n, alphabet=ALNUM):
    return "".join(R.choice(alphabet) for _ in range(n))


def digits(n):
    return rnd(n, string.digits)


def b64url(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def github():
    body = rnd(30)
    return "gh" + "p_" + body + github_checksum(body)


def make():
    pem_lines = "\n".join(rnd(64, ALNUM + "+/") for _ in range(6))
    return {
        "aws-access-key-id": "AK" + "IA" + rnd(16, string.ascii_uppercase + "234567"),
        "github-pat": github(),
        "github-fine-grained-pat": "github" + "_pat_" + rnd(22) + "_" + rnd(59),
        "gitlab-pat": "gl" + "pat-" + rnd(20),
        "slack-bot-token": "xo" + "xb-" + digits(11) + "-" + digits(12) + "-" + rnd(24),
        "stripe-live-secret": "sk_" + "live_" + rnd(24),
        "stripe-test-secret": "sk_" + "test_" + rnd(24),
        "openai-api-key": "sk-" + "proj-" + rnd(20) + "T3Blbk" + "FJ" + rnd(20),
        "anthropic-api-key": "sk-" + "ant-api03-" + rnd(93, ALNUM + "-_"),
        "google-api-key": "AI" + "za" + rnd(35),
        "sendgrid-api-key": "S" + "G." + rnd(22) + "." + rnd(43),
        "npm-token": "np" + "m_" + rnd(36),
        "pypi-token": "pypi-" + "AgEIcHlwaS5vcmc" + rnd(60),
        "dockerhub-pat": "dckr" + "_pat_" + rnd(27),
        "telegram-bot-token": digits(9) + ":" + "AA" + rnd(33),
        "shopify-access-token": "shp" + "at_" + rnd(32, "0123456789abcdef"),
        "digitalocean-token": "do" + "p_v1_" + rnd(64, "0123456789abcdef"),
        "huggingface-token": "h" + "f_" + rnd(34, string.ascii_letters),
        "jwt": "ey" + b64url({"alg": "HS256", "typ": "JWT"})[2:] + "." + b64url({"sub": digits(8), "iat": 1700000000}) + "." + rnd(43, ALNUM + "-_"),
        "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + pem_lines + "\n-----END RSA " + "PRIVATE KEY-----",
    }


class GitSandbox:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.config = self.root / "gitconfig"
        self.config.write_text("", encoding="utf-8")
        self.saved = {k: os.environ.get(k) for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")}
        os.environ["GIT_CONFIG_GLOBAL"] = str(self.config)
        os.environ["GIT_CONFIG_NOSYSTEM"] = "1"

    def repo(self, name="repo"):
        path = self.root / name
        path.mkdir()
        self.git(path, "init", "-q")
        self.git(path, "config", "user.name", "Test")
        self.git(path, "config", "user.email", "test@example.invalid")
        self.git(path, "config", "core.autocrlf", "false")
        return path

    @staticmethod
    def git(repo, *args, check=True):
        done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
        if check and done.returncode != 0:
            raise AssertionError(f"git {args}: {done.stderr.decode(errors='replace')}")
        return done

    def commit(self, repo, files, message="change"):
        for name, text in files.items():
            target = Path(repo) / name
            if text is None:
                target.unlink()
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
        self.git(repo, "add", "-A")
        return self.git(repo, "commit", "-q", "-m", message, check=False)

    def close(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()
