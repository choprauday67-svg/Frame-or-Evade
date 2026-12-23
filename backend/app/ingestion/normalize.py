"""Free-text normalization. What fired is recorded because it is a detection signal."""

import unicodedata

KEEP_CONTROL = frozenset("\n\t")


def normalize_text(text: str, max_chars: int) -> tuple[str, list[str]]:
    fired: list[str] = []

    # Cf covers zero-width characters, bidi overrides and Unicode tag characters.
    out = "".join(c for c in text if unicodedata.category(c) != "Cf")
    if out != text:
        fired.append("zero_width_removed")

    folded = unicodedata.normalize("NFKC", out)
    if folded != out:
        fired.append("nfkc_changed")

    clean = "".join(c for c in folded if c in KEEP_CONTROL or unicodedata.category(c) != "Cc")
    if clean != folded:
        fired.append("control_removed")

    if len(clean) > max_chars:
        clean = clean[:max_chars]
        fired.append("truncated")
    return clean, fired
