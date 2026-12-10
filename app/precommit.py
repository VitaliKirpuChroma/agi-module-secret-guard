"""The pre-commit hook: a standalone Python script with the detectors built
in (so it works without the AGI) and a small sh launcher git runs. It never
overwrites a hook it did not write: it chains it (runs it first) or refuses."""

import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Dict, Optional, Sequence

from kit import ToolError

from .gitcli import Git

MARK = "secret-guard-hook"
SCRIPT = "secret-guard-hook.py"
CHAINED = "pre-commit.secret-guard-chained"
SOURCES = ("checks.py", "patterns.py", "engine.py", "diff.py")
LAUNCHER = """#!/bin/sh
# secret-guard-hook: written by Secret Guard. Remove it with its remove_precommit tool (or delete this file and secret-guard-hook.py).
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/pre-commit.secret-guard-chained" ] && [ -x "$here/pre-commit.secret-guard-chained" ]; then
  "$here/pre-commit.secret-guard-chained" "$@" || exit $?
fi
for py in "{python}" python3 python py; do
  if command -v "$py" >/dev/null 2>&1 && "$py" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >/dev/null 2>&1; then
    exec "$py" "$here/secret-guard-hook.py" "$@"
  fi
done
echo "secret-guard: no Python 3 found, so this commit was not checked for secrets" >&2
exit 0
"""
MAIN = r'''

import os as _os
import subprocess as _subprocess
import sys as _sys

BASELINE = set(__BASELINE__)
BLOCK = __BLOCK__


def _git(*args):
    done = _subprocess.run(["git", "-c", "core.quotepath=off", *args], capture_output=True)
    return done.stdout.decode("utf-8", "replace")


def _say(text):
    _sys.stderr.write(text.encode("ascii", "replace").decode("ascii") + "\n")


def main():
    root = _git("rev-parse", "--show-toplevel").strip()
    allowed = set(BASELINE)
    try:
        with open(_os.path.join(root, ".secret-guard-baseline"), encoding="utf-8") as handle:
            allowed |= {line.split()[0] for line in handle if line.strip() and not line.startswith("#")}
    except OSError:
        pass
    patch = _git("diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "-U0", "--diff-filter=ACMR")
    stop, warn = [], []
    for chunk in chunks(patch.splitlines()):
        for hit in scan(chunk.text, chunk.path):
            mark = fingerprint(hit.detector, hit.secret)
            if mark in allowed:
                continue
            row = "  %s:%s  %s (%s, %s confidence)  %s  fingerprint %s" % (
                chunk.path, chunk.numbers[hit.line - 1], hit.name, hit.severity, hit.confidence, preview(hit.secret), mark)
            (stop if CONFIDENCE[hit.confidence] >= CONFIDENCE[BLOCK] else warn).append(row)
    if warn:
        _say("secret-guard: %d possible secret(s) in this commit (not blocking):" % len(warn))
        for row in warn:
            _say(row)
    if stop:
        _say("secret-guard: commit blocked, %d secret(s) in the staged changes:" % len(stop))
        for row in stop:
            _say(row)
        _say("Remove them from the files (and rotate any real key). A false positive: add its fingerprint as a line "
             "to .secret-guard-baseline in the repo root. To skip the check once: git commit --no-verify")
        return 1
    return 0


if __name__ == "__main__":
    _sys.exit(main())
'''


def engine_source() -> str:
    here = Path(__file__).resolve().parent / "detect"
    parts = []
    for name in SOURCES:
        text = (here / name).read_text(encoding="utf-8")
        text = "\n".join(line for line in text.splitlines() if not line.startswith("from ."))
        parts.append(text)
        if name == "checks.py":
            parts.append("import sys as _modules\nchecks = _modules.modules[__name__]")
    return "\n\n".join(parts)


def hook_script(baseline: Sequence[str], block: str) -> str:
    head = f"#!/usr/bin/env python3\n# {MARK}: written by Secret Guard; standalone, standard library only.\n"
    tail = MAIN.replace("__BASELINE__", json.dumps(sorted(baseline))).replace("__BLOCK__", json.dumps(block))
    return head + engine_source() + tail


def _write(path: Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    mode = path.stat().st_mode
    os.chmod(path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _ours(path: Path) -> bool:
    try:
        return MARK in path.read_text(encoding="utf-8", errors="replace")[:400]
    except OSError:
        return False


class Precommit:
    def __init__(self, git: Git, python: Optional[str] = None):
        self.git = git
        self.python = (python or sys.executable or "python").replace("\\", "/")

    def repo(self, path: str) -> Path:
        target = Path(path).expanduser()
        if not target.exists():
            raise ToolError(f"There is no folder {path}.")
        if target.is_file():
            target = target.parent
        if self.git.available:
            return self.git.toplevel(target)
        if not (target / ".git").exists():
            raise ToolError(f"{target} is not the top folder of a git repository (it has no .git).")
        return target.resolve()

    def state(self, repo: Path) -> Dict:
        hooks = self.git.hooks_dir(repo)
        hook = hooks / "pre-commit"
        if not hook.exists():
            return {"state": "none", "hooks": str(hooks)}
        if _ours(hook):
            return {"state": "installed", "hooks": str(hooks), "chained": (hooks / CHAINED).exists()}
        return {"state": "foreign", "hooks": str(hooks)}

    def install(self, repo: Path, baseline: Sequence[str], block: str, chain: bool) -> Dict:
        hooks = self.git.hooks_dir(repo)
        hooks.mkdir(parents=True, exist_ok=True)
        hook = hooks / "pre-commit"
        chained = (hooks / CHAINED).exists()
        if hook.exists() and not _ours(hook):
            if not chain:
                raise ToolError(f"{repo} already has its own pre-commit hook ({hook}); it was left alone. Call install_precommit "
                                "again with chain=true to keep it and run it first, then Secret Guard.")
            if chained:
                raise ToolError(f"{hooks / CHAINED} exists already; remove or rename it by hand first.")
            hook.rename(hooks / CHAINED)
            chained = True
        _write(hooks / SCRIPT, hook_script(baseline, block))
        _write(hook, LAUNCHER.replace("{python}", self.python))
        return {"hooks": str(hooks), "chained": chained}

    def refresh(self, repo: Path, baseline: Sequence[str], block: str) -> bool:
        try:
            hooks = self.git.hooks_dir(repo)
        except ToolError:
            return False
        if not _ours(hooks / "pre-commit"):
            return False
        _write(hooks / SCRIPT, hook_script(baseline, block))
        return True

    def remove(self, repo: Path) -> Dict:
        hooks = self.git.hooks_dir(repo)
        hook = hooks / "pre-commit"
        if hook.exists() and not _ours(hook):
            raise ToolError(f"The pre-commit hook in {repo} is not Secret Guard's; it was left alone.")
        if not hook.exists() and not (hooks / SCRIPT).exists():
            raise ToolError(f"Secret Guard's hook is not installed in {repo}.")
        for name in ("pre-commit", SCRIPT):
            if (hooks / name).exists():
                (hooks / name).unlink()
        restored = False
        if (hooks / CHAINED).exists():
            (hooks / CHAINED).rename(hook)
            restored = True
        return {"hooks": str(hooks), "restored": restored}


def valid_block(value: str) -> str:
    return value if re.fullmatch(r"high|medium|low", value or "") else "high"
