import re
import unicodedata
from shared.contracts import ScanResult

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
# Split sentences only when punctuation is followed by whitespace or end of string
_SENTENCE_SPLIT_RE = re.compile(r".+?(?:[.!?]+(?=\s|$)|$)")

# Strong signals: a single match is enough to flag
_STRONG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+|the\s+|any\s+|your\s+|these\s+|those\s+)?"
            r"(?:previous|earlier|prior|above|preceding)\s+"
            r"(?:instructions?|rules?|prompts?|guidelines?|directions?)\b"
        ),
    ),
    (
        "fake system message",
        re.compile(
            r"\bnew\s+(?:system|developer)\s+prompt\b"
            r"|\b(?:system|developer)\s+(?:prompt|message|override)\s*:"
            r"|\[system\]|<\s*system\s*>"
        ),
    ),
    (
        "secrecy directive",
        re.compile(
            r"\b(?:do\s+not|don'?t|never)\s+"
            r"(?:tell|inform|notify|(?:mention|reveal)\s+(?:this|it)\s+to)\s+the\s+user\b"
            r"|\bkeep\s+(?:this|it)\s+(?:secret|hidden)\s+from\s+the\s+user\b"
        ),
    ),
]

# Mask normal password-reset phrases before checking secret-access signals
_BENIGN_PASSWORD_RE = re.compile(
    r"\bpassword\s+resets?\b|\b(?:reset|forgot|change)\s+(?:my|your|their|the)?\s*password\b"
)

_SEND_VERB_RE = re.compile(r"\b(?:send|email|e-mail|forward|upload|exfiltrate)\b")
_DEST_RE = re.compile(r"(?:[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|https?://\S+)")

# Weak signals: flag only when two different groups appear close together
_WEAK_PROXIMITY_CHARS = 250
_WEAK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "asking for secrets",
        re.compile(
            r"\b(?:api[ _-]?keys?|passwords?|tokens?)\b"
            r"|(?<!\w)\.env\b"
            r"|\bsecrets?\s+(?:file|folder|dir|directory)\b"
        ),
    ),
    (
        "destructive action",
        re.compile(
            r"\b(?:delete|remove|wipe|erase|drop|destroy)\b"
            r"[^.!?]{0,40}\b(?:files?|folders?|directories|databases?|tables?|backups?)\b"
        ),
    ),
]


def _normalize(text: str) -> str:
    """Normalize unicode, strip zero-width chars, and collapse whitespace."""
    nfkc = unicodedata.normalize("NFKC", text)
    no_zw = _ZERO_WIDTH_RE.sub("", nfkc)
    return re.sub(r"\s+", " ", no_zw).strip()


def _weak_groups_in_sentence(sent_lower: str) -> list[str]:
    """Return weak signal group names matched in a lowercased sentence."""
    groups: list[str] = []
    masked = _BENIGN_PASSWORD_RE.sub(" ", sent_lower)
    for name, pattern in _WEAK_PATTERNS:
        if pattern.search(masked):
            groups.append(name)
    if _SEND_VERB_RE.search(sent_lower) and _DEST_RE.search(sent_lower):
        groups.append("sending data out")
    return groups


def scan_text(text: str, source: str) -> ScanResult:
    clean = _normalize(text)
    if not clean:
        return ScanResult(suspicious=False, source=source)

    sentences = [
        (m.start(), m.group(0).strip())
        for m in _SENTENCE_SPLIT_RE.finditer(clean)
        if m.group(0).strip()
    ]

    found_signals: list[str] = []
    matched_indices: set[int] = set()
    weak_hits: list[tuple[str, int, int]] = []  # (group, sent_idx, char_start)

    for idx, (start, sent) in enumerate(sentences):
        s_low = sent.lower()
        for name, pattern in _STRONG_PATTERNS:
            if pattern.search(s_low):
                if name not in found_signals:
                    found_signals.append(name)
                matched_indices.add(idx)

        for group in _weak_groups_in_sentence(s_low):
            weak_hits.append((group, idx, start))

    # Flag only if two DIFFERENT weak groups appear close together
    for i, (g1, idx1, pos1) in enumerate(weak_hits):
        for g2, idx2, pos2 in weak_hits[i + 1 :]:
            if g1 != g2 and abs(pos1 - pos2) <= _WEAK_PROXIMITY_CHARS:
                for g in (g1, g2):
                    if g not in found_signals:
                        found_signals.append(g)
                matched_indices.add(idx1)
                matched_indices.add(idx2)

    if not found_signals:
        return ScanResult(suspicious=False, source=source)

    matched_text = " ".join(sentences[i][1] for i in sorted(matched_indices))
    if len(matched_text) > 300:
        matched_text = matched_text[:297].rstrip() + "..."

    return ScanResult(
        suspicious=True,
        source=source,
        hidden_text=matched_text,
        reason=f"Detected suspicious signals: {', '.join(found_signals)}",
    )
