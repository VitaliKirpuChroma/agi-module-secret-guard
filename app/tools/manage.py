"""The managing tools: accept false positives (the baseline), the git
pre-commit hook on and off, and the state with the findings so far."""

from typing import Any

from kit import Context, Result, Tool, ToolError, boolean, integer, obj, string
from kit.text import ago, lines, more, table

from ..detect.engine import SEVERITY
from ..guard import Guard
from ..report import NEXT, findings_table


class AddToBaseline(Tool):
    name = "add_to_baseline"
    title = "Accept a false positive"
    description = ("Accept a finding as a known false positive (or a key you meant to keep) by its fingerprint: it "
                   "is no longer reported by scans, hooks or the pre-commit hook. Gives back what was accepted.")
    input_schema = obj({
        "fingerprint": string("The finding's 16-character fingerprint, as scans and get_status show it."),
        "reason": string("Why it is fine, like 'test fixture' or 'public demo key'.", default=""),
    }, required=["fingerprint"])
    idempotent = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        done = self.guard.accept(args["fingerprint"], args["reason"])
        what = done["detector"] or "a finding not seen in a scan yet"
        head = "Accepted" if done["added"] else "Already accepted (reason updated)"
        return Result(f"{head}: {done['fingerprint']} ({what}). It is left out of scans, hooks and pre-commit checks "
                      "from now on. Undo it on the module's page, Baseline tab.", data=done)


class ListBaseline(Tool):
    name = "list_baseline"
    title = "List accepted false positives"
    description = ("List the findings accepted as false positives (the baseline): fingerprint, detector, preview, "
                   "reason and when. Use it to review what Secret Guard has been told to ignore.")
    input_schema = obj({
        "limit": integer("How many to list.", minimum=1, maximum=200, default=50),
        "offset": integer("How many to skip, for the next page.", minimum=0, default=0),
    })
    read_only = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        rows = self.guard.store.baseline(args["limit"], args["offset"])
        total = self.guard.store.baseline_count()
        if not rows:
            return "The baseline is empty: no finding has been accepted as a false positive."
        shown = [dict(r, when=ago(r["added"])) for r in rows]
        return Result(lines(f"{total} accepted finding(s).",
                            table(shown, ["fingerprint", "detector", "preview", "reason", "when"]),
                            more(len(rows), total, args["offset"], "entries")), data={"baseline": rows, "total": total})


class InstallPrecommit(Tool):
    name = "install_precommit"
    title = "Install the git pre-commit hook"
    description = ("Install a standalone pre-commit hook in a git repo that blocks commits holding secrets (it has "
                   "the detectors built in and works without the AGI). An existing hook of the repo is never "
                   "overwritten: with chain=true it is kept and run first, else this refuses.")
    input_schema = obj({
        "path": string("The repository folder."),
        "chain": boolean("When the repo already has its own pre-commit hook: keep it and run it before Secret Guard.",
                         default=False),
    }, required=["path"])
    idempotent = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        done = self.guard.install(args["path"], args["chain"])
        chained = " Its own earlier hook runs first." if done["chained"] else ""
        return Result(f"The pre-commit hook is on in {done['repo']} ({done['hooks']}).{chained} Commits with "
                      f"{self.guard.block_level}-confidence secrets are blocked; `git commit --no-verify` skips it once. "
                      "remove_precommit takes it out.", data=done)


class RemovePrecommit(Tool):
    name = "remove_precommit"
    title = "Remove the git pre-commit hook"
    description = ("Remove Secret Guard's pre-commit hook from a git repo and put back the repo's own hook if it "
                   "was chained. A hook Secret Guard did not write is left alone.")
    input_schema = obj({"path": string("The repository folder.")}, required=["path"])
    destructive = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        done = self.guard.uninstall(args["path"])
        back = " The repo's own hook is back in place." if done["restored"] else ""
        return Result(f"Secret Guard's pre-commit hook was removed from {done['repo']}.{back}", data=done)


class GetStatus(Tool):
    name = "get_status"
    title = "Findings and status"
    description = ("Get the secrets found so far, worst first (optionally only one severity, detector or scan), with "
                   "counts by severity, recent scans, the baseline size, git and the hooks. Use it to review or "
                   "follow up on findings.")
    input_schema = obj({
        "severity": string("Only this severity.", enum=["", "critical", "high", "medium", "low"], default=""),
        "detector": string("Only this detector id, like aws-access-key-id.", default=""),
        "scan": string("Only the findings of this scan id, like s1a2b3c4d.", default=""),
        "limit": integer("How many findings to list.", minimum=1, maximum=200, default=25),
        "offset": integer("How many to skip, for the next page.", minimum=0, default=0),
    })
    read_only = True

    def __init__(self, guard: Guard):
        self.guard = guard

    def run(self, args: dict, ctx: Context) -> Any:
        store = self.guard.store
        if args["scan"] and not store.scan(args["scan"]):
            raise ToolError(f"No scan {args['scan']}. Recent scans: "
                            + (", ".join(s["id"] for s in store.scans(5)) or "none yet") + ".")
        filters = {"severity": args["severity"], "detector": args["detector"], "scan_id": args["scan"]}
        rows = store.findings(args["limit"], args["offset"], **filters)
        total = store.count(**filters)
        s = self.guard.summary()
        sev = ", ".join(f"{s['severity'][k]} {k}" for k in sorted(s["severity"], key=lambda k: -SEVERITY[k])) or "none"
        scans = [dict(x, when=ago(x["started"])) for x in s["scans"][:5]]
        repos = [r for r in self.guard.repos() if r["state"] == "installed"]
        parts = [f"{s['total']} open finding(s): {sev}. {s['baseline']} accepted in the baseline. "
                 f"git: {'yes' if s['git'] else 'not found'}. Pre-commit hook in {len(repos)} repo(s). "
                 f"Hooks block {s['block_level']}-confidence secrets."]
        if rows:
            parts += [findings_table(rows), more(len(rows), total, args["offset"], "findings"), NEXT]
        elif s["total"]:
            parts.append("No findings match these filters.")
        else:
            parts.append("Nothing found yet: call scan_path on a project folder, or scan_git_history on a repo.")
        if scans:
            parts.append("Recent scans:\n" + table(scans, ["id", "kind", "target", "state", "findings", "when"]))
        return Result(lines(*parts), data={"findings": rows, "total": total, "summary": {
            k: s[k] for k in ("total", "baseline", "severity", "git", "block_level")}})


def tools(guard: Guard):
    return [AddToBaseline(guard), ListBaseline(guard), InstallPrecommit(guard), RemovePrecommit(guard), GetStatus(guard)]
