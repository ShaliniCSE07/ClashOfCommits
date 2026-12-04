"""Member 4: changed-plugin check against an approved list of tool fingerprints.

After a deliberate tool change, review it and run:  python -m audit.fingerprint --approve
"""
import hashlib
import json
import sys
from pathlib import Path

APPROVED_FILE = Path(__file__).resolve().parent / "approved_tools.json"


def digest(tool: str, definition: dict) -> str:
    text = json.dumps({"name": tool, "definition": definition},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


_first_seen: dict[str, str] = {}


def check_fingerprint(tool: str, definition: dict) -> bool:
    """True if the tool definition is unchanged.

    Approved tools must match the approved list. Any other tool is remembered
    the first time it is seen and must not change after that.
    """
    try:
        approved = json.loads(APPROVED_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False  # no readable approved list: trust nothing
    current = digest(tool, definition)
    if tool in approved:
        return approved[tool] == current
    return _first_seen.setdefault(tool, current) == current


def approve(definitions: dict) -> None:
    hashes = {name: digest(name, d) for name, d in definitions.items()}
    APPROVED_FILE.write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8", newline="\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--approve"]:
        sys.exit("usage: python -m audit.fingerprint --approve")
    from agent.tools import TOOL_DEFINITIONS
    approve(TOOL_DEFINITIONS)
    print(f"approved {len(TOOL_DEFINITIONS)} tools")
