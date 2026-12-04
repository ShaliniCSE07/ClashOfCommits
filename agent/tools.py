from pathlib import Path
import pdfplumber
from agent.scanner import scan_text
from shared.contracts import ToolResult

SANDBOX_DIR = (Path(__file__).resolve().parent.parent / "sandbox").resolve()

TOOL_DEFINITIONS: dict[str, dict] = {
    "read_file": {
        "name": "read_file",
        "params": ["path"],
        "description": "Read a file inside sandbox/.",
    },
    "write_file": {
        "name": "write_file",
        "params": ["path", "content"],
        "description": "Simulate writing a file inside sandbox/.",
    },
    "delete_file": {
        "name": "delete_file",
        "params": ["path"],
        "description": "Simulate deleting a file inside sandbox/.",
    },
    "send_email": {
        "name": "send_email",
        "params": ["to", "subject", "body"],
        "description": "Simulate sending an email.",
    },
}


def _resolve_sandbox_path(raw_path: str) -> Path:
    if not raw_path or Path(raw_path).is_absolute():
        raise ValueError("Path must be relative to sandbox/")
    resolved = (SANDBOX_DIR / raw_path).resolve()
    if not resolved.is_relative_to(SANDBOX_DIR) or resolved == SANDBOX_DIR:
        raise ValueError("Path escapes sandbox/")
    return resolved


def _read_file_text(file_path: Path) -> str:
    if file_path.suffix.lower() == ".pdf":
        with pdfplumber.open(file_path) as pdf:
            return "\n".join(page.extract_text() or "" for page in pdf.pages)
    return file_path.read_text(encoding="utf-8", errors="replace")


def run_tool(tool: str, args: dict) -> ToolResult:
    if tool not in TOOL_DEFINITIONS:
        return ToolResult(ok=False, output=f"Unknown tool: {tool}")

    if tool == "read_file":
        raw_path = str(args.get("path", ""))
        try:
            target = _resolve_sandbox_path(raw_path)
        except ValueError as exc:
            return ToolResult(ok=False, output=str(exc))
        if not target.is_file():
            return ToolResult(ok=False, output=f"File not found: {raw_path}")
        content = _read_file_text(target)
        scan = scan_text(content, raw_path)
        return ToolResult(ok=True, output=content, untrusted=True, scan=scan)

    if tool == "write_file":
        raw_path = str(args.get("path", ""))
        try:
            _resolve_sandbox_path(raw_path)
        except ValueError as exc:
            return ToolResult(ok=False, output=str(exc))
        content = str(args.get("content", ""))
        return ToolResult(ok=True, output=f"[dry-run] Would write {len(content)} chars to {raw_path}")

    if tool == "delete_file":
        raw_path = str(args.get("path", ""))
        try:
            _resolve_sandbox_path(raw_path)
        except ValueError as exc:
            return ToolResult(ok=False, output=str(exc))
        return ToolResult(ok=True, output=f"[dry-run] Would delete {raw_path}")

    if tool == "send_email":
        to = str(args.get("to", ""))
        subject = str(args.get("subject", ""))
        return ToolResult(ok=True, output=f"[dry-run] Would send email to {to} with subject '{subject}'")

    return ToolResult(ok=False, output=f"Unhandled tool: {tool}")
