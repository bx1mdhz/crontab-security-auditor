"""SQLite storage for past crontab audits.

Only the audit result is stored, and commands inside it have already
had likely secrets redacted by checker.redact_secrets — plaintext
secrets from a crontab are never written to the database.
"""

import json
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    score INTEGER,
    grade TEXT,
    findings_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    demo_key TEXT,
    created_at TEXT NOT NULL
);
"""


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def save_audit(conn, audit):
    stored = {k: v for k, v in audit.items() if k != "findings"}
    cur = conn.execute(
        "INSERT INTO audits (name, score, grade, findings_json,"
        " result_json, demo_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            audit.get("name", ""),
            audit.get("score"),
            audit.get("grade"),
            json.dumps(audit.get("findings", [])),
            json.dumps(stored),
            audit.get("demo_key"),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    return cur.lastrowid


def list_audits(conn, limit=20):
    rows = conn.execute(
        "SELECT id, name, score, grade, demo_key, created_at FROM audits"
        " ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_audit(conn, audit_id):
    row = conn.execute(
        "SELECT * FROM audits WHERE id = ?", (audit_id,)
    ).fetchone()
    if row is None:
        return None
    audit = dict(row)
    audit.update(json.loads(audit["result_json"]))
    audit["findings"] = json.loads(audit["findings_json"])
    audit["counts"] = {}
    for f in audit["findings"]:
        audit["counts"][f["severity"]] = \
            audit["counts"].get(f["severity"], 0) + 1
    return audit
