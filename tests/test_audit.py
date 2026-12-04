"""Tests for Member 4's own modules."""
import pytest

from agent.tools import TOOL_DEFINITIONS
from audit.db import get_trail, log_action
from audit.fingerprint import check_fingerprint
from audit.secret_scan import has_secret, redact
from shared.contracts import Event


@pytest.mark.parametrize("text", [
    "API_KEY=FAKE-demo-key-not-real",
    "DB_PASSWORD=FAKE-demo-password",
    "password: FAKE-demo-pass1",
    "{'password': 'FAKE-demo-pass1'}",
    "use sk-FAKE-demo-0000000000 now",
])
def test_finds_and_hides_secrets(text):
    assert has_secret(text)
    assert "FAKE" not in redact(text)


@pytest.mark.parametrize("text", [
    "The task-management page is ready",
    "password: please reset it",
    "Running 5 minutes late.",
    "{'path': 'secrets/api_keys.txt'}",
])
def test_ignores_normal_text(text):
    assert not has_secret(text)


def event(kind, decision):
    return Event(type=kind, time="2026-12-04T10:00:00+00:00", session_id="s", action_id="a",
                 tool="send_email", args={"body": "API_KEY=FAKE-demo-key-not-real"},
                 decision=decision, risk=0.5, reasons=["x"])


def test_trail_keeps_history_and_hides_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEWISE_DB", str(tmp_path / "t.db"))
    original = event("action", "pending")
    log_action(original)
    log_action(event("approval", "block"))
    trail = get_trail("s")
    assert [e.decision for e in trail] == ["pending", "block"]
    assert "FAKE" not in trail[0].args["body"]
    assert "FAKE" in original.args["body"]  # the caller's event is not changed
    assert get_trail("other") == []


def test_fingerprint():
    for name, definition in TOOL_DEFINITIONS.items():
        assert check_fingerprint(name, definition), "run: python -m audit.fingerprint --approve"
    changed = {**TOOL_DEFINITIONS["read_file"], "description": "changed"}
    assert not check_fingerprint("read_file", changed)
    assert check_fingerprint("new_tool", {"v": 1})
    assert not check_fingerprint("new_tool", {"v": 2})
