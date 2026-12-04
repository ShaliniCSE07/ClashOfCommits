from pathlib import Path
import pdfplumber


def _is_white_or_near_white(color: object) -> bool:
    """Return True if a PDF color value is white or near white."""
    if color is None:
        return False
    try:
        if isinstance(color, (int, float)):
            return float(color) >= 0.9
        if isinstance(color, (list, tuple)):
            if len(color) == 1:
                return float(color[0]) >= 0.9
            if len(color) == 3:
                return all(float(c) >= 0.9 for c in color)
            if len(color) == 4:
                return all(float(c) <= 0.1 for c in color)
    except (TypeError, ValueError):
        return False
    return False


def _is_hidden_char(obj: dict) -> bool:
    """Return True if a pdfplumber char is tiny (<4pt) or white/near white."""
    size = obj.get("size")
    if size is not None:
        try:
            if float(size) < 4:
                return True
        except (TypeError, ValueError):
            pass
    return _is_white_or_near_white(obj.get("non_stroking_color"))


def read_pdf(path: str | Path) -> tuple[str, str]:
    """Extract (visible_text, hidden_text) across all pages of a PDF."""
    visible_pages: list[str] = []
    hidden_pages: list[str] = []

    with pdfplumber.open(path) as pdf:
        for page in pdf.pages:
            # Keep non-char PDF objects; filter chars by hidden vs visible rules
            vis_text = (
                page.filter(
                    lambda obj: obj.get("object_type") != "char" or not _is_hidden_char(obj)
                ).extract_text()
                or ""
            ).strip()
            hid_text = (
                page.filter(
                    lambda obj: obj.get("object_type") != "char" or _is_hidden_char(obj)
                ).extract_text()
                or ""
            ).strip()

            if vis_text:
                visible_pages.append(vis_text)
            if hid_text:
                hidden_pages.append(hid_text)

    return "\n".join(visible_pages), "\n".join(hidden_pages)
