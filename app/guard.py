"""Secret Guard's service: scans text, files, folders and git history,
turns hits into findings that never hold the secret, records them,
announces new ones once, and decides a hook verdict."""

import secrets
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from kit import Context, ToolError
from kit import hooks as verdicts
from kit.jobs import Job, Jobs

from .detect import engine
from .detect.diff import chunks
from .files import extra_patterns, read_text, walk
from .gitcli import Git
from .precommit import Precommit, valid_block
from .report import scan_result
from .store import GuardStore

RANK = {"low": 0, "medium": 1, "high": 2}


def finding(hit, file: str = "", line: Optional[int] = None, commit: str = "", date: str = "") -> Dict:
    return {
        "fingerprint": engine.fingerprint(hit.detector, hit.secret), "detector": hit.detector, "name": hit.name,
        "severity": hit.severity, "confidence": hit.confidence, "preview": engine.preview(hit.secret), "file": file,
        "line": hit.line if line is None else line, "col": hit.col, "commit_id": commit, "author_date": date,
        "note": hit.note,
    }


class Guard:
    def __init__(self, cfg, store: GuardStore, agi, jobs: Jobs, git: Optional[Git] = None,
                 precommit: Optional[Precommit] = None):
        self.cfg = cfg
        self.store = store
        self.agi = agi
        self.jobs = jobs
        self.git = git or Git()
        self.precommit = precommit or Precommit(self.git)

    @property
    def entropy(self) -> bool:
        return self.cfg.flag("entropy", True)

    @property
    def block_level(self) -> str:
        return valid_block(self.cfg.setting("block_level", "high"))

    @property
    def max_bytes(self) -> int:
        return int(max(1.0, self.cfg.number("max_file_kb", 2048)) * 1024)

    def check(self, text: str, path: str = "") -> List[Dict]:
        hits = engine.scan(text or "", path, self.entropy)
        out = []
        for hit in hits:
            item = finding(hit, path)
            item["start"], item["end"] = hit.start, hit.end
            item["baselined"] = self.store.in_baseline(item["fingerprint"])
            out.append(item)
        return out

    def redact(self, text: str, include_low: bool = True) -> (str, List[Dict]):
        hits = [h for h in engine.scan(text or "", "", self.entropy) if include_low or h.confidence != "low"]
        hits = [h for h in hits if not self.store.in_baseline(engine.fingerprint(h.detector, h.secret))]
        return engine.redact(text or "", hits), [finding(h) for h in hits]

    def verdict(self, text: str) -> (str, List[Dict]):
        items = [f for f in self.check(text) if not f["baselined"]]
        level = RANK[self.block_level]
        stop = [f for f in items if RANK[f["confidence"]] >= level]
        warn = [f for f in items if f not in stop and f["confidence"] == "medium"]
        if stop:
            listed = "; ".join(f"{f['name']} ({f['preview']}, fingerprint {f['fingerprint']})" for f in stop[:5])
            return verdicts.block(
                f"Secret Guard stopped this: it holds {len(stop)} secret(s): {listed}. Take the secret out (redact_text "
                "gives a safe copy) and try again; never paste a live key. A false positive: add_to_baseline with its "
                "fingerprint."), items
        if warn:
            listed = "; ".join(f"{f['name']} ({f['preview']})" for f in warn[:5])
            return verdicts.allow(f"Secret Guard: this may hold a secret ({listed}). Do not repeat it, store it or "
                                  "commit it; use redact_text for a safe copy."), items
        return verdicts.allow(), items

    def target(self, path: str) -> Path:
        if not (path or "").strip():
            raise ToolError("Say which file or folder to scan, like C:\\code\\my-app.")
        target = Path(path.strip().strip('"')).expanduser()
        if not target.exists():
            raise ToolError(f"There is no file or folder {path}. Check the path (absolute paths work best).")
        return target.resolve()

    def start(self, kind: str, path: str, max_commits: int = 0) -> Job:
        if kind == "git":
            self.git.need()
            target = self.git.toplevel(self.target(path))
            title = f"Scan the git history of {target.name}"
            return self.jobs.start("git", title, lambda ctx: self._git(target, ctx, max_commits))
        target = self.target(path)
        return self.jobs.start("path", f"Scan {target.name or target}", lambda ctx: self._path(target, ctx))

    def _path(self, target: Path, ctx: Context) -> Dict:
        scan_id = "s" + secrets.token_hex(4)
        key = str(target)
        self.store.start_scan(scan_id, "path", key)
        files = list(walk(target, extra_patterns(self.cfg.setting("extra_ignore"))))
        done, skipped, state = 0, 0, "failed"
        found: Dict[tuple, Dict] = {}
        try:
            for index, path in enumerate(files):
                ctx.check()
                rel = path.name if target.is_file() else str(path.relative_to(target)).replace("\\", "/")
                if index % 25 == 0:
                    ctx.progress(index, len(files), rel)
                text, why = read_text(path, self.max_bytes)
                if text is None:
                    skipped += 1
                    continue
                done += 1
                for hit in engine.scan(text, rel, self.entropy):
                    item = finding(hit, rel)
                    found.setdefault((item["fingerprint"], rel), item)
            state = "done"
        finally:
            fresh = self.store.record(scan_id, "path", key, found.values())
            total = self.store.end_scan(scan_id, "path", key, done, state if state == "done" else "cancelled", state == "done")
        self._announce(fresh, found.values(), key)
        return scan_result(self.store, {"scan": scan_id, "kind": "path", "target": key, "files": done,
                                        "skipped": skipped, "findings": total, "new": len(fresh)})

    def _git(self, repo: Path, ctx: Context, max_commits: int) -> Dict:
        scan_id = "s" + secrets.token_hex(4)
        key = str(repo)
        self.store.start_scan(scan_id, "git", key)
        total = self.git.count(repo)
        if max_commits:
            total = min(total, max_commits) if total else max_commits
        commits, last, state = 0, None, "failed"
        found: Dict[tuple, Dict] = {}
        try:
            for chunk in chunks(self.git.log_lines(repo, max_commits)):
                ctx.check()
                if chunk.commit != last:
                    last = chunk.commit
                    commits += 1
                    if commits % 10 == 0:
                        ctx.progress(commits, total or None, f"commit {chunk.commit[:8]}")
                for hit in engine.scan(chunk.text, chunk.path, self.entropy):
                    item = finding(hit, chunk.path, chunk.numbers[hit.line - 1], chunk.commit, chunk.date)
                    found[(item["fingerprint"], chunk.path)] = item
            state = "done"
        finally:
            fresh = self.store.record(scan_id, "git", key, found.values())
            count = self.store.end_scan(scan_id, "git", key, total, state if state == "done" else "cancelled", state == "done")
        self._announce(fresh, found.values(), key)
        return scan_result(self.store, {"scan": scan_id, "kind": "git", "target": key, "commits": commits,
                                        "findings": count, "new": len(fresh)})

    def _announce(self, fresh: Sequence[str], items, target: str) -> None:
        by = {f["fingerprint"]: f for f in items}
        for mark in fresh:
            item = by.get(mark)
            if item is None or self.store.in_baseline(mark) or not self.store.mark_alerted(mark):
                continue
            where = f"{item['file']}:{item['line']}" if item["file"] else target
            if item.get("commit_id"):
                where += f" (commit {item['commit_id'][:8]})"
            self.agi.event("secret_found", f"{item['name']} ({item['severity']}) in {where} under {target}: {item['preview']}",
                           key=mark, name=item["name"])

    def accept(self, fingerprint: str, reason: str = "") -> Dict:
        mark = (fingerprint or "").strip().lower()
        if len(mark) != 16 or any(c not in "0123456789abcdef" for c in mark):
            raise ToolError(f"'{fingerprint}' is not a fingerprint: it is 16 hex characters, like 3fa91c0d22b6e8a1, "
                            "as scan results and get_status show it.")
        known = self.store.finding(mark) or {}
        added = self.store.baseline_add(mark, known.get("detector", ""), known.get("preview", ""), reason)
        self.refresh_hooks()
        return {"fingerprint": mark, "added": added, "known": bool(known), "detector": known.get("name", "")}

    def unaccept(self, fingerprint: str) -> bool:
        removed = self.store.baseline_remove((fingerprint or "").strip().lower())
        self.refresh_hooks()
        return removed

    def refresh_hooks(self) -> None:
        for repo in self.store.repos():
            try:
                self.precommit.refresh(Path(repo["path"]), self.store.baseline_prints(), self.block_level)
            except (OSError, ToolError):
                continue

    def install(self, path: str, chain: bool) -> Dict:
        repo = self.precommit.repo(path)
        done = self.precommit.install(repo, self.store.baseline_prints(), self.block_level, chain)
        self.store.repo_set(str(repo), done["chained"])
        done["repo"] = str(repo)
        return done

    def uninstall(self, path: str) -> Dict:
        repo = self.precommit.repo(path)
        done = self.precommit.remove(repo)
        self.store.repo_drop(str(repo))
        done["repo"] = str(repo)
        return done

    def repos(self) -> List[Dict]:
        seen, out = set(), []
        candidates = [r["path"] for r in self.store.repos()] + self.store.scanned_targets()
        for path in candidates:
            if path in seen:
                continue
            seen.add(path)
            p = Path(path)
            if not (p / ".git").exists():
                continue
            try:
                state = self.precommit.state(p)
            except (OSError, ToolError):
                continue
            out.append({"path": path, "name": p.name, **state})
        return out

    def summary(self) -> Dict:
        return {
            "total": self.store.count(), "baseline": self.store.baseline_count(),
            "severity": {r["key"]: r["n"] for r in self.store.group("severity", 10)},
            "detectors": self.store.group("detector", 12), "files": self.store.group("file", 12),
            "scans": self.store.scans(8), "running": [j.snapshot() for j in self.jobs.running()],
            "git": self.git.available, "block_level": self.block_level, "entropy": self.entropy,
            "detector_count": len(engine.detectors()), "at": time.time(),
        }
