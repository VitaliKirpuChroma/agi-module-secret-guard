"""What Secret Guard keeps: scans, findings (never the secret itself, only a
redacted preview and a fingerprint), the baseline of accepted false
positives, the fingerprints already announced, and repos with its hook."""

import time
from typing import Dict, Iterable, List, Optional

from kit import Store

MIGRATIONS = [
    """
    CREATE TABLE scans (id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, started REAL NOT NULL,
                        ended REAL, files INTEGER DEFAULT 0, findings INTEGER DEFAULT 0, state TEXT DEFAULT 'running');
    CREATE TABLE findings (id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, detector TEXT NOT NULL, name TEXT NOT NULL,
                           severity TEXT NOT NULL, confidence TEXT NOT NULL, preview TEXT NOT NULL, kind TEXT NOT NULL,
                           target TEXT NOT NULL, file TEXT NOT NULL DEFAULT '', line INTEGER, col INTEGER,
                           commit_id TEXT NOT NULL DEFAULT '', author_date TEXT DEFAULT '', note TEXT DEFAULT '',
                           first_seen REAL NOT NULL, last_seen REAL NOT NULL, scan_id TEXT NOT NULL,
                           UNIQUE (fingerprint, kind, target, file, commit_id));
    CREATE INDEX findings_target ON findings (kind, target);
    CREATE TABLE baseline (fingerprint TEXT PRIMARY KEY, detector TEXT DEFAULT '', preview TEXT DEFAULT '',
                           reason TEXT DEFAULT '', added REAL NOT NULL);
    CREATE TABLE alerted (fingerprint TEXT PRIMARY KEY, at REAL NOT NULL);
    CREATE TABLE repos (path TEXT PRIMARY KEY, installed REAL NOT NULL, chained INTEGER DEFAULT 0);
    """,
]
SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"
FIELDS = ("fingerprint", "detector", "name", "severity", "confidence", "preview", "file", "line", "col",
          "commit_id", "author_date", "note")


class GuardStore:
    def __init__(self, path):
        self.db = Store(path, MIGRATIONS)

    def start_scan(self, scan_id: str, kind: str, target: str) -> None:
        self.db.run("INSERT INTO scans (id, kind, target, started) VALUES (?, ?, ?, ?)", (scan_id, kind, target, time.time()))

    def end_scan(self, scan_id: str, kind: str, target: str, files: int, state: str, replace: bool) -> int:
        with self.db.tx() as db:
            if replace:
                db.execute("DELETE FROM findings WHERE kind = ? AND target = ? AND scan_id != ?", (kind, target, scan_id))
            count = db.execute("SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan_id,)).fetchone()[0]
            db.execute("UPDATE scans SET ended = ?, files = ?, findings = ?, state = ? WHERE id = ?",
                       (time.time(), files, count, state, scan_id))
        return count

    def record(self, scan_id: str, kind: str, target: str, items: Iterable[Dict]) -> List[str]:
        now = time.time()
        fresh: List[str] = []
        with self.db.tx() as db:
            for f in items:
                known = db.execute("SELECT 1 FROM findings WHERE fingerprint = ? LIMIT 1", (f["fingerprint"],)).fetchone()
                if not known:
                    fresh.append(f["fingerprint"])
                values = [f.get(k, "") if k not in ("line", "col") else f.get(k) for k in FIELDS]
                db.execute(
                    f"INSERT INTO findings ({', '.join(FIELDS)}, kind, target, first_seen, last_seen, scan_id) "
                    f"VALUES ({', '.join('?' * len(FIELDS))}, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (fingerprint, kind, target, file, commit_id) DO UPDATE SET line = excluded.line, "
                    "col = excluded.col, severity = excluded.severity, confidence = excluded.confidence, "
                    "note = excluded.note, last_seen = excluded.last_seen, scan_id = excluded.scan_id",
                    values + [kind, target, now, now, scan_id])
        return fresh

    def _where(self, severity: str = "", detector: str = "", search: str = "", scan_id: str = "",
               baselined: bool = False):
        clauses, params = [], []
        if not baselined:
            clauses.append("fingerprint NOT IN (SELECT fingerprint FROM baseline)")
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if detector:
            clauses.append("detector = ?")
            params.append(detector)
        if scan_id:
            clauses.append("scan_id = ?")
            params.append(scan_id)
        if search:
            clauses.append("(file LIKE ? OR target LIKE ? OR name LIKE ? OR fingerprint LIKE ?)")
            params += ["%" + search + "%"] * 4
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

    def findings(self, limit: int = 50, offset: int = 0, **filters) -> List[Dict]:
        where, params = self._where(**filters)
        rows = self.db.rows(f"SELECT * FROM findings{where} ORDER BY {SEVERITY_ORDER}, last_seen DESC, file, line "
                            "LIMIT ? OFFSET ?", params + [limit, offset])
        return [dict(r) for r in rows]

    def count(self, **filters) -> int:
        where, params = self._where(**filters)
        return int(self.db.value(f"SELECT COUNT(*) FROM findings{where}", params, 0))

    def finding(self, fingerprint: str) -> Optional[Dict]:
        row = self.db.one("SELECT * FROM findings WHERE fingerprint = ? LIMIT 1", (fingerprint,))
        return dict(row) if row else None

    def group(self, column: str, limit: int = 12) -> List[Dict]:
        if column not in ("severity", "detector", "file", "target"):
            raise ValueError(column)
        label = "name" if column == "detector" else column
        rows = self.db.rows(f"SELECT {column} AS key, MAX({label}) AS label, COUNT(*) AS n FROM findings "
                            "WHERE fingerprint NOT IN (SELECT fingerprint FROM baseline) "
                            f"GROUP BY {column} ORDER BY n DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def scans(self, limit: int = 10) -> List[Dict]:
        return [dict(r) for r in self.db.rows("SELECT * FROM scans ORDER BY started DESC LIMIT ?", (limit,))]

    def scan(self, scan_id: str) -> Optional[Dict]:
        row = self.db.one("SELECT * FROM scans WHERE id = ?", (scan_id,))
        return dict(row) if row else None

    def mark_alerted(self, fingerprint: str) -> bool:
        cur = self.db.run("INSERT OR IGNORE INTO alerted (fingerprint, at) VALUES (?, ?)", (fingerprint, time.time()))
        return cur.rowcount > 0

    def baseline_add(self, fingerprint: str, detector: str, preview: str, reason: str) -> bool:
        existed = self.in_baseline(fingerprint)
        self.db.run("INSERT INTO baseline (fingerprint, detector, preview, reason, added) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT (fingerprint) DO UPDATE SET reason = excluded.reason",
                    (fingerprint, detector, preview, reason, time.time()))
        return not existed

    def baseline_remove(self, fingerprint: str) -> bool:
        return self.db.run("DELETE FROM baseline WHERE fingerprint = ?", (fingerprint,)).rowcount > 0

    def in_baseline(self, fingerprint: str) -> bool:
        return self.db.one("SELECT 1 FROM baseline WHERE fingerprint = ?", (fingerprint,)) is not None

    def baseline(self, limit: int = 200, offset: int = 0) -> List[Dict]:
        return [dict(r) for r in self.db.rows("SELECT * FROM baseline ORDER BY added DESC LIMIT ? OFFSET ?", (limit, offset))]

    def baseline_count(self) -> int:
        return int(self.db.value("SELECT COUNT(*) FROM baseline", (), 0))

    def baseline_prints(self) -> List[str]:
        return [r[0] for r in self.db.rows("SELECT fingerprint FROM baseline ORDER BY fingerprint")]

    def repo_set(self, path: str, chained: bool) -> None:
        self.db.run("INSERT INTO repos (path, installed, chained) VALUES (?, ?, ?) ON CONFLICT (path) DO UPDATE SET "
                    "installed = excluded.installed, chained = excluded.chained", (path, time.time(), int(chained)))

    def repo_drop(self, path: str) -> None:
        self.db.run("DELETE FROM repos WHERE path = ?", (path,))

    def repos(self) -> List[Dict]:
        return [dict(r) for r in self.db.rows("SELECT * FROM repos ORDER BY path")]

    def scanned_targets(self) -> List[str]:
        return [r[0] for r in self.db.rows("SELECT DISTINCT target FROM scans ORDER BY target")]
