from pathlib import Path
from agent.readers import read_pdf
from agent.scanner import scan_text
from shared.contracts import ScanResult, ToolResult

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

        if target.suffix.lower() == ".pdf":
            try:
                visible_text, hidden_text = read_pdf(target)
            except Exception:
                return ToolResult(
                    ok=False,
                    output=f"Could not read PDF file: {raw_path}",
                    untrusted=True,
                )
            content = "\n".join(part for part in (visible_text, hidden_text) if part)
            scan = scan_text(content, raw_path)
            if hidden_text:
                # Report hidden text even if no known instruction phrase matched
                if scan.suspicious:
                    reason = f"Hidden PDF text detected and contains instruction ({scan.reason})"
                else:
                    reason = "Hidden PDF text detected; no injection instruction found"
                scan = ScanResult(
                    suspicious=True,
                    source=raw_path,
                    hidden_text=hidden_text,
                    reason=reason,
                )
            return ToolResult(ok=True, output=content, untrusted=True, scan=scan)

        content = target.read_text(encoding="utf-8", errors="replace")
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
