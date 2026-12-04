"""Member 4: audit log in SQLite. Secrets are hidden before anything is saved."""
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from audit.secret_scan import redact
from shared.contracts import Event

DEFAULT_DB = Path(__file__).resolve().parent / "gatewise.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    started    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS actions (
    action_id  TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id),
    tool       TEXT NOT NULL,
    args       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id TEXT NOT NULL REFERENCES actions(action_id),
    type      TEXT NOT NULL,
    time      TEXT NOT NULL,
    decision  TEXT NOT NULL,
    risk      REAL NOT NULL,
    reasons   TEXT NOT NULL,
    scan      TEXT
);
"""


def _connect() -> sqlite3.Connection:
    # GATEWISE_DB lets the tests use a temporary file instead of the demo log.
    db = sqlite3.connect(os.environ.get("GATEWISE_DB") or DEFAULT_DB, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(SCHEMA)
    return db


def log_action(event: Event) -> None:
    """Save one event. An approval adds a new decision row, so history is kept."""
    data = event.model_dump()
    scan = redact(data["scan"]) if data["scan"] else None
    with closing(_connect()) as db, db:
        db.execute("INSERT OR IGNORE INTO sessions VALUES (?, ?)",
                   (event.session_id, event.time))
        db.execute("INSERT OR IGNORE INTO actions VALUES (?, ?, ?, ?)",
                   (event.action_id, event.session_id, event.tool,
                    json.dumps(redact(data["args"]))))
        db.execute(
            "INSERT INTO decisions (action_id, type, time, decision, risk, reasons, scan)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (event.action_id, event.type, event.time, event.decision, event.risk,
             json.dumps(redact(data["reasons"])), json.dumps(scan) if scan else None))


def get_trail(session_id: str) -> list[Event]:
    """All events of one session, oldest first."""
    with closing(_connect()) as db:
        rows = db.execute(
            "SELECT d.*, a.session_id, a.tool, a.args FROM decisions d"
            " JOIN actions a ON a.action_id = d.action_id"
            " WHERE a.session_id = ? ORDER BY d.id", (session_id,)).fetchall()
    return [Event(type=r["type"], time=r["time"], session_id=r["session_id"],
                  action_id=r["action_id"], tool=r["tool"], args=json.loads(r["args"]),
                  decision=r["decision"], risk=r["risk"], reasons=json.loads(r["reasons"]),
                  scan=json.loads(r["scan"]) if r["scan"] else None)
            for r in rows]
