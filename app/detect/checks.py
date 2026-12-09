"""Checks a candidate secret must pass: structure and checksum validators
(GitHub CRC32, JWT, PEM, base64 credentials), Shannon entropy, and the
false-positive filters (placeholders, UUIDs, hashes, lockfiles, fixtures)."""

import base64
import binascii
import json
import math
import re
import zlib

B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
PLACEHOLDER = re.compile(
    r"(?i)(x{5,}|\*{3,}|\.{3,}|your[_\-\s.]?(?:own[_\-\s.]?)?(?:api[_\-\s.]?)?(?:key|token|secret|pass(?:word)?|id)"
    r"|example|sample|dummy|placeholder|changeme|change[_\-]me|redacted|replace[_\-]?me|insert[_\-]?(?:key|here)"
    r"|<[^>]{0,40}>|\$\{[^}]*\}|\{\{[^}]*\}\}|%\([a-z_]+\)s|0123456789|abcdefghij|qwertyuiop"
    r"|0{8,}|1{8,}|not[_\-]?a[_\-]?real|^\$[a-z_]|^%[a-z_]+%$|key[_\-]?here|token[_\-]?here)")
UUID = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
HEX = re.compile(r"^[0-9a-fA-F]+$")
BASE64ISH = re.compile(r"^[A-Za-z0-9+/=_\-.]+$")
HASH_CONTEXT = re.compile(r"(?i)(integrity|sha1|sha256|sha384|sha512|md5|checksum|hash|digest|etag|commit|revision|nonce|sri)\W{0,4}$")
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
             "cargo.lock", "go.sum", "composer.lock", "gemfile.lock", "packages.lock.json", "flake.lock", "uv.lock",
             "bun.lockb", "mix.lock", "pubspec.lock", "podfile.lock", "gradle.lockfile"}
FIXTURE_PATH = re.compile(r"(?i)(^|[\\/])(tests?|spec|specs|__tests__|__mocks__|fixtures?|testdata|test_data|mocks?|examples?|samples?)([\\/]|$)"
                          r"|[._\-](test|tests|spec|fixture|example|sample)\.[a-z0-9]+$|\.(example|sample|template|dist)$")
WEAK_VALUES = {"password", "passwd", "secret", "token", "apikey", "api_key", "true", "false", "null", "none", "nil",
               "undefined", "string", "required", "optional", "empty", "default", "unknown", "admin", "root", "user",
               "username", "value", "changeit", "test", "testing", "secret_key", "access_token", "bearer"}
CODE_VALUE = re.compile(r"^(?:\$|%|@|\{|\[|\(|os\.|process\.|env\.|getenv|settings\.|config\.|self\.|this\.|params\.|args\.|import\b)")


def shannon(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    size = float(len(text))
    return -sum(n / size * math.log2(n / size) for n in counts.values())


def base62(number, width=6):
    out = ""
    while number:
        number, rest = divmod(number, 62)
        out = B62[rest] + out
    return out.rjust(width, "0")


def github_checksum(random_part):
    return base62(zlib.crc32(random_part.encode("ascii")) & 0xFFFFFFFF)


def check_github(secret, text=""):
    body = secret.split("_", 1)[1] if "_" in secret else ""
    if len(body) != 36:
        return None
    return github_checksum(body[:30]) == body[30:]


def _b64url(part):
    part = part.replace("-", "+").replace("_", "/")
    return base64.b64decode(part + "=" * (-len(part) % 4))


def check_jwt(secret, text=""):
    parts = secret.split(".")
    if len(parts) != 3:
        return False
    try:
        header = json.loads(_b64url(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url(parts[1]).decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and "alg" in header and isinstance(payload, dict)


def check_pem(secret, text=""):
    body = re.sub(r"(?m)^[A-Za-z\-]+:.*$", "", secret)
    body = re.sub(r"\s+", "", body)
    body = body.replace("\\n", "").replace('"', "")
    if len(body) < 40 or not re.match(r"^[A-Za-z0-9+/=]+$", body):
        return False
    return not PLACEHOLDER.search(body)


def check_basic_auth(secret, text=""):
    try:
        decoded = base64.b64decode(secret + "=" * (-len(secret) % 4), validate=True).decode("utf-8")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return False
    user, sep, password = decoded.partition(":")
    return bool(sep and user and len(password) >= 3 and not is_placeholder(password))


def check_service_account(secret, text=""):
    return bool(re.search(r'"type"\s*:\s*"service_account"', text))


def check_entropy(secret, text=""):
    return shannon(secret) >= 3.5


def is_placeholder(value):
    if not value:
        return True
    if PLACEHOLDER.search(value):
        return True
    core = re.sub(r"^[A-Za-z]+[_\-]", "", value) if len(value) > 12 else value
    if len(core) >= 12 and len(set(core.lower())) < 5:
        return True
    return False


def is_weak_value(value):
    low = value.lower().strip("'\"")
    return low in WEAK_VALUES or bool(CODE_VALUE.match(value)) or is_placeholder(value)


def is_lockfile(path):
    name = re.split(r"[\\/]", path or "")[-1].lower()
    return name in LOCKFILES or name.endswith(".lock")


def is_fixture(path):
    return bool(path and FIXTURE_PATH.search(path))


def looks_random(value):
    if len(value) < 16 or is_placeholder(value):
        return False
    if UUID.match(value):
        return False
    if HEX.match(value):
        return (len(value) >= 32 and shannon(value) >= 3.0
                and any(c.isalpha() for c in value) and any(c.isdigit() for c in value))
    if not BASE64ISH.match(value):
        return False
    classes = sum(1 for test in (str.islower, str.isupper, str.isdigit) if any(test(c) for c in value))
    if classes < 3 or not any(c.isdigit() for c in value):
        return False
    if value.count("/") >= 3 or value.count(".") >= 3 or value.count("-") >= 4 or value.count("_") >= 4:
        return False
    if re.search(r"[a-z]{3,}[A-Z][a-z]{2,}[A-Z][a-z]{2,}", value):
        return False
    return shannon(value) >= (4.2 if len(value) >= 24 else 3.9)


def hash_context(before):
    return bool(HASH_CONTEXT.search(before[-24:].rstrip(" \t=:\"'")))
