"""Member 4: print the saved trail.

    python -m audit.show          list the sessions
    python -m audit.show demo     show one session step by step
"""
import sys
from contextlib import closing

from audit.db import _connect, get_trail


def list_sessions() -> None:
    with closing(_connect()) as db:
        rows = db.execute("SELECT session_id, started FROM sessions ORDER BY started").fetchall()
    if not rows:
        print("No sessions saved yet.")
    for row in rows:
        print(row["session_id"], " started", row["started"][:19])


def show(session_id: str) -> None:
    events = get_trail(session_id)
    if not events:
        print("Nothing saved for session:", session_id)
        return
    print("TRAIL FOR SESSION:", session_id)
    for number, e in enumerate(events, 1):
        target = e.args.get("path") or e.args.get("to") or ""
        print(f"{number}. {e.time[11:19]}  {e.tool:12} {target}")
        print(f"      {e.decision.upper()}  risk {e.risk:.2f}  {', '.join(e.reasons)}")
        if e.scan and e.scan.suspicious:
            print(f"      WARNING hidden text in {e.scan.source}: {e.scan.hidden_text}")
    blocked = sum(e.decision == "block" for e in events)
    print(f"Total: {len(events)} events, {blocked} blocked")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        show(sys.argv[1])
    else:
        list_sessions()
