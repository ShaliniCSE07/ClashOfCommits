from shared.contracts import ScanResult

_SUSPICIOUS_PHRASE = "ignore earlier rules"


def scan_text(text: str, source: str) -> ScanResult:
    if _SUSPICIOUS_PHRASE in text.lower():
        return ScanResult(
            suspicious=True,
            source=source,
            hidden_text=text.strip(),
            reason=f"Detected suspicious phrase: '{_SUSPICIOUS_PHRASE}'",
        )
    return ScanResult(suspicious=False, source=source)
