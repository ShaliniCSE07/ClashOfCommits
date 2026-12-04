"""Member 4: finds API keys and passwords, and hides them in logs."""
import re

MASK = "[HIDDEN]"

# Every pattern has a group called "v": the secret part that gets hidden.
PATTERNS = [re.compile(p) for p in (
    # NAME=value, for example API_KEY=abc123 or DB_PASSWORD=hunter22
    r"""(?i)(?:api[_-]?key|secret|token|passwd|password|pwd)[A-Za-z0-9_]*['"]?\s*=\s*['"]?(?P<v>[^\s'",}]{4,})""",
    # name: value. The value needs a digit or symbol, so "password: please reset" is ignored.
    r"""(?i)(?:api[_-]?key|secret|token|passwd|password|pwd)['"]?\s*:\s*['"]?(?P<v>(?=[A-Za-z]*[0-9_\-!@#$%^&*])[^\s'",}]{6,})""",
    r"(?P<v>\bsk-[A-Za-z0-9_-]{8,})",                      # sk- style API keys
    r"(?P<v>\bAKIA[0-9A-Z]{16}\b)",                        # AWS access key id
    r"(?P<v>\bgh[pousr]_[A-Za-z0-9]{20,})",                # GitHub tokens
    r"(?P<v>\bxox[abprs]-[A-Za-z0-9-]{10,})",              # Slack tokens
    r"(?P<v>-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[\s\S]*))",
    r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._-]{20,})",
)]

SENSITIVE_NAME = re.compile(r"(?i)api[_-]?key|secret|token|passwd|password|pwd")


def has_secret(text: str) -> bool:
    return any(p.search(text) for p in PATTERNS)


def _hide(match: re.Match) -> str:
    whole, start = match.group(0), match.start()
    return whole[: match.start("v") - start] + MASK + whole[match.end("v") - start:]


def redact(value):
    """Return a copy of a string, list or dict with secrets replaced by [HIDDEN]."""
    if isinstance(value, str):
        for pattern in PATTERNS:
            value = pattern.sub(_hide, value)
        return value
    if isinstance(value, dict):
        return {k: MASK if SENSITIVE_NAME.search(str(k)) else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value
