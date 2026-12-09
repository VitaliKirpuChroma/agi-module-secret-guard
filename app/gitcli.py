"""The git command line, run as a subprocess: where a repo's hooks live, how
many commits it has, and its full history as a patch stream."""

import os
import shutil
import subprocess
from pathlib import Path
from typing import Iterator, List, Optional

from kit import ToolError

from .detect.diff import LOG_FORMAT

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class Git:
    def __init__(self, program: Optional[str] = None):
        self.program = program if program is not None else (shutil.which("git") or "")

    @property
    def available(self) -> bool:
        return bool(self.program)

    def need(self) -> None:
        if not self.available:
            raise ToolError("git is not installed or not on PATH, so the history cannot be read. Install git "
                            "(https://git-scm.com) and restart the module, or use scan_path for the files as they are now.")

    def _env(self) -> dict:
        env = dict(os.environ)
        env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat", "LC_ALL": "C"})
        return env

    def run(self, repo: Path, *args: str, timeout: float = 60) -> str:
        self.need()
        try:
            done = subprocess.run([self.program, "-C", str(repo), *args], capture_output=True, timeout=timeout,
                                  env=self._env(), creationflags=NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ToolError(f"git {args[0]} failed: {e}") from None
        if done.returncode != 0:
            raise ToolError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()[:300]}")
        return done.stdout.decode("utf-8", "replace")

    def toplevel(self, path: Path) -> Path:
        try:
            out = self.run(path, "rev-parse", "--show-toplevel").strip()
        except ToolError:
            raise ToolError(f"{path} is not inside a git repository. Pass the folder of a repo (one that has a .git).") from None
        return Path(out).resolve()

    def count(self, repo: Path) -> int:
        try:
            return int(self.run(repo, "rev-list", "--all", "--count").strip() or 0)
        except (ToolError, ValueError):
            return 0

    def log_lines(self, repo: Path, max_commits: int = 0) -> Iterator[str]:
        self.need()
        args: List[str] = [self.program, "-C", str(repo), "-c", "core.quotepath=off", "log", "-p", "--all", "--no-color",
                           "--no-ext-diff", "--no-textconv", "-U0", "--diff-filter=AMRC", "--find-renames", LOG_FORMAT]
        if max_commits:
            args.append(f"--max-count={max_commits}")
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self._env(),
                                creationflags=NO_WINDOW)
        try:
            for raw in proc.stdout:
                yield raw.decode("utf-8", "replace")
            proc.wait(timeout=30)
            if proc.returncode not in (0, None):
                err = proc.stderr.read().decode("utf-8", "replace").strip()
                if "does not have any commits" in err:
                    return
                raise ToolError(f"git log failed: {err[:300]}")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdout.close()
            proc.stderr.close()

    def hooks_dir(self, repo: Path) -> Path:
        if self.available:
            try:
                out = self.run(repo, "rev-parse", "--git-path", "hooks").strip()
                path = Path(out)
                return (path if path.is_absolute() else Path(repo) / path).resolve()
            except ToolError:
                pass
        dot = Path(repo) / ".git"
        if dot.is_file():
            text = dot.read_text(encoding="utf-8", errors="replace").strip()
            if text.startswith("gitdir:"):
                target = Path(text[7:].strip())
                return ((target if target.is_absolute() else Path(repo) / target) / "hooks").resolve()
        if dot.is_dir():
            return (dot / "hooks").resolve()
        raise ToolError(f"{repo} is not a git repository (no .git in it).")
