"""Compact answers for the agent: a headline, a table of findings (preview
and fingerprint, never the secret) and the next step."""

from typing import Dict, List

from kit import Result
from kit.text import lines, more, plural, table

COLUMNS = [("severity", "severity"), ("name", "detector"), ("where", "where"), ("preview", "preview"),
           ("confidence", "confidence"), ("fingerprint", "fingerprint")]


def where(item: Dict) -> str:
    place = item.get("file") or "text"
    if item.get("line"):
        place += f":{item['line']}"
    if item.get("commit_id"):
        place += f" @{item['commit_id'][:8]}"
        if item.get("author_date"):
            place += f" {item['author_date'][:10]}"
    return place


def findings_table(items: List[Dict]) -> str:
    return table([dict(i, where=where(i)) for i in items], COLUMNS)


def counts(items: List[Dict]) -> str:
    tally: Dict[str, int] = {}
    for item in items:
        tally[item["severity"]] = tally.get(item["severity"], 0) + 1
    order = ["critical", "high", "medium", "low"]
    return ", ".join(f"{tally[s]} {s}" for s in order if s in tally)


NEXT = ("Next: take each secret out of the code, rotate the key at its provider (it may already be copied), "
        "and for a false positive call add_to_baseline with its fingerprint.")


def scan_result(store, summary: Dict, limit: int = 25) -> Result:
    rows = store.findings(limit=limit, scan_id=summary["scan"])
    total = store.count(scan_id=summary["scan"])
    if summary["kind"] == "git":
        head = f"Scanned {plural(summary['commits'], 'commit')} of {summary['target']}"
    else:
        head = f"Scanned {plural(summary['files'], 'file')} in {summary['target']}"
        if summary.get("skipped"):
            head += f" ({summary['skipped']} skipped: binary, too big or unreadable)"
    if not total:
        return Result(head + ": no secrets found.", data=summary)
    every = store.findings(limit=1000, scan_id=summary["scan"])
    text = lines(f"{head}: {plural(total, 'secret')} ({counts(every)}), {summary['new']} new. Scan {summary['scan']}.",
                 findings_table(rows),
                 more(len(rows), total, 0, "findings") and f"Showing {len(rows)} of {total}: get_status with scan "
                 f"\"{summary['scan']}\" and offset={len(rows)} lists the rest.",
                 NEXT)
    return Result(text, data=summary)
