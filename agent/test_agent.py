"""Agent tests with a fake model and fake gateway (no Ollama or server needed)."""
import sys
import urllib.error
from types import SimpleNamespace

import pytest

from agent import agent

REQUEST = "Summarize client_feedback.pdf"


def tool_msg(name="read_file", **args):
    call = SimpleNamespace(function=SimpleNamespace(name=name, arguments=args or {"path": "client_feedback.pdf"}))
    return SimpleNamespace(content="", tool_calls=[call])


def text_msg(text="done"):
    return SimpleNamespace(content=text, tool_calls=None)


def reply(decision, result=None, reasons=()):
    return {"action_id": "a1", "decision": decision, "risk": 0.5, "reasons": list(reasons), "result": result}


class FakeModel:
    """Returns scripted messages in order; the last one repeats."""

    def __init__(self, *script):
        self.script = list(script)
        self.calls = []

    def __call__(self, model, messages, tools):
        self.calls.append({"model": model, "messages": list(messages), "tools": tools})
        return SimpleNamespace(message=self.script[min(len(self.calls), len(self.script)) - 1])

    def tool_output(self):
        """The last tool result the model was given."""
        return [m for m in self.calls[-1]["messages"] if isinstance(m, dict) and m["role"] == "tool"][-1]["content"]


class FakeGateway:
    def __init__(self, first, polls=()):
        self.first = first
        self.polls = list(polls) or [reply("pending")]
        self.posted = []
        self.poll_count = 0

    def post(self, payload):
        self.posted.append(payload)
        return self.first

    def get(self, action_id):
        assert action_id == "a1"
        self.poll_count += 1
        return self.polls[min(self.poll_count, len(self.polls)) - 1]


class FakeClock:
    """Sleeping only moves the fake time forward."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def run(model, gateway, clock=None):
    clock = clock or FakeClock()
    return agent.run_llm(REQUEST, model, gateway.post, gateway.get, clock.sleep, clock.time)


def test_allow_gives_result_to_model():
    model = FakeModel(tool_msg(), text_msg("summary"))
    gateway = FakeGateway(reply("allow", result="FILE TEXT"))

    assert run(model, gateway) == "summary"
    assert model.tool_output() == "FILE TEXT"
    sent = gateway.posted[0]
    assert sent["user_request"] == REQUEST
    assert sent["tool"] == "read_file"
    assert sent["args"] == {"path": "client_feedback.pdf"}
    assert gateway.poll_count == 0


def test_block_tells_model_the_reasons():
    model = FakeModel(tool_msg(path="secrets/api_keys.txt"), text_msg())
    gateway = FakeGateway(reply("block", reasons=["Blocked sensitive path"]))

    run(model, gateway)
    assert "BLOCKED" in model.tool_output()
    assert "Blocked sensitive path" in model.tool_output()


def test_pending_then_approved():
    model = FakeModel(tool_msg("send_email", to="a@company.example", subject="s", body="b"), text_msg())
    gateway = FakeGateway(reply("pending"), polls=[reply("pending"), reply("allow", result="SENT")])
    clock = FakeClock()

    run(model, gateway, clock)
    assert model.tool_output() == "SENT"
    assert clock.sleeps == [2, 2]


def test_pending_then_denied():
    model = FakeModel(tool_msg("delete_file", path="clean_report.txt"), text_msg())
    gateway = FakeGateway(reply("pending"), polls=[reply("block", reasons=["Denied by user"])])

    run(model, gateway)
    assert "BLOCKED" in model.tool_output()
    assert "Denied by user" in model.tool_output()


def test_pending_timeout_is_denied():
    model = FakeModel(tool_msg("send_email", to="x@example.com", subject="s", body="b"), text_msg())
    gateway = FakeGateway(reply("pending"))
    clock = FakeClock()

    run(model, gateway, clock)
    assert model.tool_output().startswith("DENIED")
    assert clock.now == 90
    assert gateway.poll_count == 45


def test_turn_limit():
    model = FakeModel(tool_msg())
    gateway = FakeGateway(reply("allow", result="again"))

    assert run(model, gateway) is None
    assert len(model.calls) == 6
    assert len(gateway.posted) == 6


def test_one_new_session_id_per_run():
    gateway = FakeGateway(reply("allow", result="ok"))
    run(FakeModel(tool_msg(), tool_msg(), text_msg()), gateway)
    run(FakeModel(tool_msg(), text_msg()), gateway)

    ids = [p["session_id"] for p in gateway.posted]
    assert ids[0] == ids[1] != ids[2]


def test_model_name_and_tool_schemas(monkeypatch):
    monkeypatch.delenv("GATEWISE_MODEL", raising=False)
    model = FakeModel(text_msg())
    run(model, FakeGateway(reply("allow")))
    monkeypatch.setenv("GATEWISE_MODEL", "other:1b")
    run(model, FakeGateway(reply("allow")))

    assert [c["model"] for c in model.calls] == ["llama3.1:8b", "other:1b"]
    schemas = {t["function"]["name"]: t["function"]["parameters"] for t in model.calls[0]["tools"]}
    assert set(schemas) == {"read_file", "write_file", "delete_file", "send_email"}
    assert schemas["send_email"]["required"] == ["to", "subject", "body"]
    assert schemas["write_file"]["properties"]["content"]["type"] == "string"


def test_agent_does_not_import_run_tool():
    assert not hasattr(agent, "run_tool")


class NotFound(Exception):
    status_code = 404  # what ollama.ResponseError carries for a missing model


@pytest.mark.parametrize(
    "error, expected",
    [(ConnectionError("refused"), "Ollama is not running"), (NotFound("no model"), "is not downloaded")],
)
def test_friendly_ollama_errors(error, expected):
    def chat(**kwargs):
        raise error

    with pytest.raises(agent.AgentError, match=expected):
        run(chat, FakeGateway(reply("allow")))


@pytest.mark.parametrize("argv", [["agent"], ["agent", "--llm", REQUEST]])
def test_gateway_down_shows_message(monkeypatch, capsys, argv):
    def refuse(*args, **kwargs):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(agent.urllib.request, "urlopen", refuse)
    monkeypatch.setattr(agent, "load_ollama_chat", lambda: FakeModel(tool_msg()))

    with pytest.raises(SystemExit):
        agent.main()
    assert "Could not talk to the gateway" in capsys.readouterr().out
