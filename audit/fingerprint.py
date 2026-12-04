import hashlib
import json
from typing import Any

_FINGERPRINTS: dict[str, str] = {}


def check_fingerprint(tool: str, definition: Any) -> bool:
    serialized = json.dumps(definition, sort_keys=True, default=str)
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    if tool not in _FINGERPRINTS:
        _FINGERPRINTS[tool] = digest
        return True
    return _FINGERPRINTS[tool] == digest
