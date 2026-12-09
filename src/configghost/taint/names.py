"""Normalizes IDA import and PLT symbol names to match recovered CAF entries."""

def normalize_imported_name(name: str | None) -> str | None:
    if not name:
        return name
    text = name.strip()
    if text.startswith("__imp_"):
        text = text[6:]
    if text.startswith("."):
        text = text[1:]
    for suffix in ("@plt", "_ptr"):
        if text.endswith(suffix):
            text = text[: -len(suffix)]
            break
    return text or name
