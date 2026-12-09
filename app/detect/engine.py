"""The scanner: runs every detector and the entropy detector over a text,
drops placeholders, allow-marked lines and overlaps, and gives back hits
with line and column; plus the redacted preview, the fingerprint and
redaction. Standard library only: the pre-commit hook embeds it."""

import bisect
import hashlib
import re
from collections import namedtuple

from . import checks
from .patterns import DB_SCHEMES, build

Hit = namedtuple("Hit", "detector name severity confidence secret start end line col note")
CONFIDENCE = {"low": 0, "medium": 1, "high": 2}
SEVERITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}
ALLOW_MARK = re.compile(r"(?i)secret-guard:\s*allow|pragma:\s*allowlist[ -]secret|gitleaks:allow")
ENTROPY_WORDS = re.compile(r"(?i)(key|secret|token|passw|pwd|credential|auth|private|sign|salt|bearer|cookie|session)")
CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=_\-.])([A-Za-z0-9+/_\-.]{20,200}={0,2})(?![A-Za-z0-9+/=_\-.])")
ENTROPY = ("high-entropy", "High-entropy string near a secret word", "medium")
DETECTORS = build(checks)


def detectors():
    return list(DETECTORS) + [ENTROPY]


def fingerprint(detector, secret):
    return hashlib.sha256((detector + ":" + secret).encode("utf-8")).hexdigest()[:16]


def preview(secret):
    flat = "".join(secret.split())
    if len(flat) >= 10:
        return flat[:4] + "..." + flat[-2:]
    if len(flat) >= 6:
        return flat[:2] + "..."
    return "..."


def lower(confidence):
    return {"high": "medium", "medium": "low"}.get(confidence, "low")


class _Lines:
    def __init__(self, text):
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
        self.text = text

    def where(self, offset):
        index = bisect.bisect_right(self.starts, offset) - 1
        return index + 1, offset - self.starts[index] + 1

    def line(self, offset):
        index = bisect.bisect_right(self.starts, offset) - 1
        end = self.starts[index + 1] - 1 if index + 1 < len(self.starts) else len(self.text)
        return self.text[self.starts[index]:end]


def _judge(det, match, text, path, fixture):
    secret = match.group("s")
    if checks.is_placeholder(secret):
        return None
    confidence, note = det.confidence, ""
    if det.generic:
        if checks.is_weak_value(secret):
            return None
        if det.id == "connection-url-password":
            scheme = match.group("scheme").lower()
            if scheme in ("http", "https") and checks.shannon(secret) < 2.5:
                return None
            if scheme in DB_SCHEMES:
                confidence = "high"
        if det.id == "password-assignment" and len(secret) < 8 and secret.isalpha():
            confidence = "low"
        if fixture:
            confidence, note = "low", "in a test or example file"
    if det.validator is not None:
        verdict = det.validator(secret, text)
        if verdict is False and det.strict:
            return None
        if verdict is True and det.id.startswith("github"):
            note = "checksum verified"
        elif verdict is False:
            note = "checksum does not match: a test or made-up token?"
    return confidence, note


def scan(text, path="", entropy=True, only=None):
    if not text:
        return []
    low = text.lower()
    lines = _Lines(text)
    fixture = checks.is_fixture(path)
    found = []
    for order, det in enumerate(DETECTORS):
        if only and det.id not in only:
            continue
        if det.keywords and not any(k in low for k in det.keywords):
            continue
        for match in det.regex.finditer(text):
            judged = _judge(det, match, text, path, fixture)
            if judged is None:
                continue
            start, end = match.span("s")
            if ALLOW_MARK.search(lines.line(start)):
                continue
            line, col = lines.where(start)
            found.append((1 if det.generic else 0, order, Hit(det.id, det.name, det.severity, judged[0], match.group("s"),
                                                                 start, end, line, col, judged[1])))
    if entropy and (not only or ENTROPY[0] in only) and not checks.is_lockfile(path) and not fixture:
        for match in CANDIDATE.finditer(text):
            value = match.group(1)
            start = match.start(1)
            row_start = text.rfind("\n", 0, start) + 1
            before = text[max(row_start, start - 48):start]
            if not ENTROPY_WORDS.search(before) or not re.search(r"[=:>(,]\s*[\"'`]?$|\s$", before):
                continue
            if checks.hash_context(before) or not checks.looks_random(value.rstrip("=")):
                continue
            if ALLOW_MARK.search(lines.line(start)):
                continue
            line, col = lines.where(start)
            found.append((2, 0, Hit(ENTROPY[0], ENTROPY[1], ENTROPY[2], "low", value, start, start + len(value), line, col, "")))
    found.sort(key=lambda item: (item[0], item[1], item[2].start))
    starts, ends, hits = [], [], []
    for _, _, hit in found:
        at = bisect.bisect_right(starts, hit.start)
        if (at > 0 and ends[at - 1] > hit.start) or (at < len(starts) and starts[at] < hit.end):
            continue
        starts.insert(at, hit.start)
        ends.insert(at, hit.end)
        hits.append(hit)
    hits.sort(key=lambda h: h.start)
    return hits


def redact(text, hits):
    out = text
    for hit in sorted(hits, key=lambda h: h.start, reverse=True):
        out = out[:hit.start] + "[REDACTED:" + hit.detector + "]" + out[hit.end:]
    return out


def strongest(hits):
    best = None
    for hit in hits:
        if best is None or (CONFIDENCE[hit.confidence], SEVERITY[hit.severity]) > (CONFIDENCE[best.confidence], SEVERITY[best.severity]):
            best = hit
    return best
