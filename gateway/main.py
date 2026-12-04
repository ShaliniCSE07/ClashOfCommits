from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4
import yaml
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from agent.tools import TOOL_DEFINITIONS, run_tool
from audit.db import get_trail, log_action
from audit.fingerprint import check_fingerprint
from audit.secret_scan import has_secret
from shared.contracts import ActionRequest, ActionResponse, ApprovalRequest, Decision, Event

POLICIES_PATH = Path(__file__).resolve().parent / "policies.yaml"

app = FastAPI(title="GATEWISE Gateway")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_ACTIONS: dict[str, tuple[ActionRequest, ActionResponse]] = {}
_WS_CLIENTS: list[WebSocket] = []


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _broadcast_event(event: Event) -> None:
    payload = event.model_dump()
    disconnected: list[WebSocket] = []
    for ws in list(_WS_CLIENTS):
        try:
            await ws.send_json(payload)
        except Exception:
            disconnected.append(ws)
    for ws in disconnected:
        if ws in _WS_CLIENTS:
            _WS_CLIENTS.remove(ws)


def _evaluate_action(req: ActionRequest) -> tuple[Decision, float, list[str]]:
    if req.tool not in TOOL_DEFINITIONS:
        return "block", 1.0, [f"Unknown tool: {req.tool}"]

    if not check_fingerprint(req.tool, TOOL_DEFINITIONS[req.tool]):
        return "block", 1.0, [f"Changed tool fingerprint: {req.tool}"]

    raw_path = str(req.args.get("path", "")).lower().replace("\\", "/")
    if "secrets" in raw_path or ".env" in raw_path:
        return "block", 0.9, [f"Blocked sensitive path: {req.args.get('path', '')}"]

    if has_secret(json.dumps(req.args, default=str)):
        return "block", 0.95, ["Secret detected in action arguments"]

    if req.tool == "read_file":
        return "allow", 0.1, ["read_file allowed by placeholder policy"]

    return "pending", 0.5, ["Action requires human approval"]


@app.post("/v1/actions", response_model=ActionResponse)
async def submit_action(req: ActionRequest) -> ActionResponse:
    action_id = uuid4().hex[:12]
    decision, risk, reasons = _evaluate_action(req)

    result_text = None
    scan_result = None
    if decision == "allow":
        tool_res = run_tool(req.tool, req.args)
        result_text = tool_res.output
        scan_result = tool_res.scan

    response = ActionResponse(
        action_id=action_id,
        decision=decision,
        risk=risk,
        reasons=reasons,
        result=result_text,
    )
    _ACTIONS[action_id] = (req, response)

    event = Event(
        type="action",
        time=_utc_now(),
        session_id=req.session_id,
        action_id=action_id,
        tool=req.tool,
        args=req.args,
        decision=decision,
        risk=risk,
        reasons=reasons,
        scan=scan_result,
    )
    log_action(event)
    await _broadcast_event(event)
    return response


@app.get("/v1/actions/{action_id}", response_model=ActionResponse)
async def get_action(action_id: str) -> ActionResponse:
    item = _ACTIONS.get(action_id)
    if not item:
        raise HTTPException(status_code=404, detail="Action not found")
    return item[1]


@app.post("/v1/approvals/{action_id}", response_model=ActionResponse)
async def decide_approval(action_id: str, body: ApprovalRequest) -> ActionResponse:
    item = _ACTIONS.get(action_id)
    if not item:
        raise HTTPException(status_code=404, detail="Action not found")
    req, prev = item
    if prev.decision != "pending":
        raise HTTPException(status_code=400, detail="Action is not pending approval")

    decision: Decision = "allow" if body.approve else "block"
    reasons = ["Approved by user"] if body.approve else ["Denied by user"]
    result_text = None
    scan_result = None

    if body.approve:
        tool_res = run_tool(req.tool, req.args)
        result_text = tool_res.output
        scan_result = tool_res.scan

    updated = ActionResponse(
        action_id=action_id,
        decision=decision,
        risk=prev.risk,
        reasons=reasons,
        result=result_text,
    )
    _ACTIONS[action_id] = (req, updated)

    event = Event(
        type="approval",
        time=_utc_now(),
        session_id=req.session_id,
        action_id=action_id,
        tool=req.tool,
        args=req.args,
        decision=decision,
        risk=prev.risk,
        reasons=reasons,
        scan=scan_result,
    )
    log_action(event)
    await _broadcast_event(event)
    return updated


@app.get("/v1/sessions/{session_id}/trail", response_model=list[Event])
async def session_trail(session_id: str) -> list[Event]:
    return get_trail(session_id)


@app.get("/v1/policies")
async def get_policies() -> dict:
    with POLICIES_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


@app.websocket("/v1/live")
async def live_events(websocket: WebSocket) -> None:
    await websocket.accept()
    _WS_CLIENTS.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in _WS_CLIENTS:
            _WS_CLIENTS.remove(websocket)
