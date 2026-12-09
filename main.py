"""Secret Guard's composition root: builds the store, the git client, the
service, the tools and the page, and serves them when run."""

from pathlib import Path
from typing import Optional

from kit import App, Config, HttpAgi, Jobs, ToolRegistry, serve

from app import routes
from app.gitcli import Git
from app.guard import Guard
from app.store import GuardStore
from app.tools import manage, scanning

INSTRUCTIONS = ("Secret Guard finds leaked secrets locally. Before you send, save or commit text that may hold keys, "
                "call scan_text (or redact_text for a safe copy). scan_path and scan_git_history scan projects; "
                "install_precommit stops secrets at commit time.")


def build(cfg: Config, agi=None, git: Optional[Git] = None) -> App:
    jobs = Jobs(workers=2)
    store = GuardStore(cfg.data_path("secret-guard.db"))
    guard = Guard(cfg, store, agi if agi is not None else HttpAgi(cfg.agi_url, cfg.key), jobs, git)
    registry = ToolRegistry(scanning.tools(guard) + manage.tools(guard))
    app = App(cfg, registry, instructions=INSTRUCTIONS, jobs=jobs)
    app.page(Path(__file__).resolve().parent / "ui", subtitle="Finds API keys and passwords before they leak")
    routes.install(app, guard)
    app.guard = guard
    return app


if __name__ == "__main__":
    serve(build(Config.from_env()))
