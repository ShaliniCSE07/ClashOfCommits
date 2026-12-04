from typing import Literal, Optional
from pydantic import BaseModel, Field

Decision = Literal["allow", "pending", "block"]


class ActionRequest(BaseModel):
    session_id: str
    user_request: str
    tool: str
    args: dict


class ActionResponse(BaseModel):
    action_id: str
    decision: Decision
    risk: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    result: Optional[str] = None


class ApprovalRequest(BaseModel):
    approve: bool


class ScanResult(BaseModel):
    suspicious: bool
    source: str
    hidden_text: str = ""
    reason: str = ""


class ToolResult(BaseModel):
    ok: bool
    output: str = ""
    untrusted: bool = False
    scan: Optional[ScanResult] = None


class JudgeResult(BaseModel):
    matches_intent: bool
    reason: str = ""


class Event(BaseModel):
    type: Literal["action", "approval"]
    time: str
    session_id: str
    action_id: str
    tool: str
    args: dict
    decision: Decision
    risk: float
    reasons: list[str] = Field(default_factory=list)
    scan: Optional[ScanResult] = None
