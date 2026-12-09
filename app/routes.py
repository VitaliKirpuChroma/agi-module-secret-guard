"""The page's JSON routes: the dashboard summary, findings with filters,
starting a scan, the live paste-box check, the baseline and the hooks."""

from kit import HttpError, Request

from .guard import Guard


def install(app, guard: Guard) -> None:
    store = guard.store

    def body(req: Request) -> dict:
        data = req.json()
        if not isinstance(data, dict):
            raise HttpError(400, "send a JSON object")
        return data

    def findings(req: Request):
        filters = {"severity": req.arg("severity"), "detector": req.arg("detector"), "search": req.arg("q"),
                   "scan_id": req.arg("scan")}
        limit = req.int_arg("limit", 100, 1, 500)
        offset = req.int_arg("offset", 0, 0)
        return {"findings": store.findings(limit, offset, **filters), "total": store.count(**filters)}

    def scan(req: Request):
        data = body(req)
        kind = data.get("kind") or "path"
        if kind not in ("path", "git"):
            raise HttpError(400, "kind is path or git")
        job = guard.start(kind, str(data.get("path") or ""), int(data.get("max_commits") or 0))
        return job.snapshot()

    def check(req: Request):
        text = str(body(req).get("text") or "")
        if len(text) > 2_000_000:
            raise HttpError(413, "that text is over 2 MB; scan it as a file instead")
        items = guard.check(text)
        redacted, _ = guard.redact(text)
        verdict, _ = guard.verdict(text)
        return {"findings": items, "redacted": redacted, "verdict": verdict}

    def baseline_add(req: Request):
        data = body(req)
        return guard.accept(str(data.get("fingerprint") or ""), str(data.get("reason") or ""))

    def baseline_remove(req: Request):
        if not guard.unaccept(str(body(req).get("fingerprint") or "")):
            raise HttpError(404, "that fingerprint is not in the baseline")
        return {"ok": True}

    def hook(req: Request):
        data = body(req)
        path = str(data.get("path") or "")
        if data.get("on"):
            return guard.install(path, bool(data.get("chain")))
        return guard.uninstall(path)

    app.route("GET", "api/summary", lambda req: guard.summary())
    app.route("GET", "api/findings", findings)
    app.route("POST", "api/scan", scan)
    app.route("POST", "api/check", check)
    app.route("GET", "api/baseline", lambda req: {"baseline": store.baseline(500), "total": store.baseline_count()})
    app.route("POST", "api/baseline", baseline_add)
    app.route("POST", "api/baseline/remove", baseline_remove)
    app.route("GET", "api/repos", lambda req: {"repos": guard.repos(), "git": guard.git.available})
    app.route("POST", "api/repos/hook", hook)

