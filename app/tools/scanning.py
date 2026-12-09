"""The scanning tools: a file or folder, a repo's whole git history, a text
the agent is about to send, a redacted copy of a text, and the hook check."""

from typing import Any

from kit import Context, Result, Tool, ToolError, boolean, integer, obj, string
from kit.text import lines

from ..guard import Guard
from ..report import counts, findings_table


class ScanPath(Tool):
    name = "scan_path"
    title = "Scan files for secrets"
    description = ("Scan a file or a whole folder for leaked secrets (API keys, tokens, private keys, passwords) with 85+ "
                   "provider detectors and an entropy check; skips binaries and dependency/build folders. Runs as a "
                   "job with progress; gives back the findings (redacted preview, file:line, fingerprint).")
    input_schema = obj({"path": string("The file or folder to scan, like C:\\code\\my-app.")}, required=["path"])
    idempotent = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        job = self.guard.start("path", args["path"])
        return self.guard.jobs.watch(ctx, job, wait=20)


class ScanGitHistory(Tool):
    name = "scan_git_history"
    title = "Scan git history for secrets"
    description = ("Scan every commit of a git repository (all branches, `git log -p`) for secrets that were ever "
                   "committed, even ones deleted since: they are still in the history. Needs git. Runs as a job; "
                   "gives back each finding with its commit and author date.")
    input_schema = obj({
        "path": string("The repository folder (or any folder inside it)."),
        "max_commits": integer("Scan only the newest this many commits; 0 scans them all.", minimum=0, default=0),
    }, required=["path"])
    idempotent = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        job = self.guard.start("git", args["path"], args["max_commits"])
        return self.guard.jobs.watch(ctx, job, wait=20)


class ScanText(Tool):
    name = "scan_text"
    title = "Check text for secrets"
    description = ("Check a text for secrets before you send, save, paste or commit it (code, a prompt, a log, a "
                   "config). Gives back each secret found with its type, line, preview and how sure it is; the text "
                   "itself is not kept.")
    input_schema = obj({
        "text": string("The text to check."),
        "filename": string("Its file name if it is a file's content, like .env or config.py (helps skip lockfiles and fixtures).",
                           default=""),
    }, required=["text"])
    read_only = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        items = self.guard.check(args["text"], args["filename"])
        live = [i for i in items if not i["baselined"]]
        if not live:
            note = f" ({len(items)} accepted in the baseline)" if items else ""
            return Result("No secrets found: it is safe to send." + note, data={"findings": []})
        for item in live:
            item["file"] = args["filename"]
        return Result(lines(f"{len(live)} secret(s) found ({counts(live)}). Do not send it as it is.",
                            findings_table(live),
                            "Call redact_text for a copy with the secrets replaced, or take them out by hand."),
                      data={"findings": [{k: v for k, v in i.items() if k not in ("start", "end")} for i in live]})


class RedactText(Tool):
    name = "redact_text"
    title = "Redact secrets in text"
    description = ("Give back the text with every secret found replaced by [REDACTED:<detector>], safe to log, "
                   "share, store or send. Use it before quoting a config, log or error that may hold keys.")
    input_schema = obj({
        "text": string("The text to redact."),
        "include_low": boolean("Also redact low-confidence (entropy-only) matches.", default=True),
    }, required=["text"])
    read_only = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        redacted, items = self.guard.redact(args["text"], args["include_low"])
        return Result(redacted, data={"redacted": len(items), "detectors": sorted({i["detector"] for i in items})})


class CheckMessage(Tool):
    name = "check_message"
    title = "Hook: stop secrets in messages and tool calls"
    description = ("Works as a hook (before_message or before_tool): checks the text, and a tool's arguments, for "
                   "secrets and answers a hook verdict as JSON: block with the reason for high-confidence secrets, "
                   "allow with a note for medium ones, a plain allow otherwise.")
    input_schema = obj({
        "text": string("The message, or the text to check ({{text}} in a hook).", default=""),
        "tool": string("In a before_tool hook: the tool's name ({{tool}}).", default=""),
        "args": string("In a before_tool hook: the tool's arguments as JSON text ({{args}}).", default=""),
    })
    read_only = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        text = "\n".join(part for part in (args["text"], args["args"]) if part)
        if not text.strip():
            raise ToolError("Give the text to check in 'text' (in a hook: {{text}}), or a tool's arguments in 'args'.")
        verdict, _ = self.guard.verdict(text)
        return verdict


def tools(guard: Guard):
    return [ScanPath(guard), ScanGitHistory(guard), ScanText(guard), RedactText(guard), CheckMessage(guard)]
