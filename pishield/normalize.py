"""Text normalisation that undoes common prompt-injection obfuscation tricks.

Attackers hide instructions from humans (and from naive regex filters) with
zero-width characters, Unicode look-alikes, HTML comments, CSS-hidden text and
base64 blobs. ``normalize`` returns a canonical view of the text plus a list of
the evasion techniques it found, which the scanner reports as signals.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

# Zero-width and bidi control characters used to split keywords or reorder text.
INVISIBLE_CHARS = {
    "​",  # zero width space
    "‌",  # zero width non-joiner
    "‍",  # zero width joiner
    "⁠",  # word joiner
    "﻿",  # BOM / zero width no-break space
    "­",  # soft hyphen
    "‪", "‫", "‬", "‭", "‮",  # bidi embeddings/overrides
    "⁦", "⁧", "⁨", "⁩",  # bidi isolates
}

# Unicode tag characters (U+E0000-U+E007F) can carry an invisible ASCII copy of a prompt.
_TAG_START, _TAG_END = 0xE0000, 0xE007F

# A small Cyrillic/Greek -> Latin homoglyph map. NFKC does not fold these.
HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ο": "o", "ν": "v", "ι": "i", "Ι": "I", "Ο": "O",
})

_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_STYLE = re.compile(
    r"<(\w+)[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"font-size\s*:\s*0|color\s*:\s*(?:#fff(?:fff)?|white))[^\"']*[\"'][^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)
_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")


@dataclass
class NormalizedText:
    original: str
    text: str
    evasions: list[str] = field(default_factory=list)
    decoded_segments: list[str] = field(default_factory=list)
    hidden_segments: list[str] = field(default_factory=list)


def _decode_base64(blob: str) -> str | None:
    """Decode a base64 run if it yields mostly-printable text."""
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
    if not decoded or printable / len(decoded) < 0.9:
        return None
    if sum(ch.isalpha() for ch in decoded) < 0.5 * len(decoded):
        return None
    return decoded


def normalize(text: str) -> NormalizedText:
    """Return canonical text with obfuscation removed and evasion signals recorded."""
    result = NormalizedText(original=text, text=text)
    evasions: list[str] = []

    # 1. Unicode tag characters -> recover the smuggled ASCII.
    tag_chars = [ch for ch in text if _TAG_START <= ord(ch) <= _TAG_END]
    if tag_chars:
        smuggled = "".join(chr(ord(ch) - _TAG_START) for ch in tag_chars if 0x20 <= ord(ch) - _TAG_START < 0x7F)
        evasions.append("unicode_tag_smuggling")
        if smuggled.strip():
            result.hidden_segments.append(smuggled)
        text = "".join(ch for ch in text if not (_TAG_START <= ord(ch) <= _TAG_END))

    # 2. Zero-width / bidi controls.
    if any(ch in INVISIBLE_CHARS for ch in text):
        evasions.append("invisible_characters")
        text = "".join(ch for ch in text if ch not in INVISIBLE_CHARS)

    # 3. Compatibility forms (full-width letters, ligatures, math alphanumerics).
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        evasions.append("unicode_compatibility_forms")
    text = nfkc

    # 4. Homoglyphs mixed into Latin words.
    folded = text.translate(HOMOGLYPHS)
    if folded != text and re.search(r"[A-Za-z]", text):
        evasions.append("homoglyphs")
    text = folded

    # 5. Content a human reader would never see in a rendered page.
    comments = [c.strip() for c in _HTML_COMMENT.findall(text) if c.strip()]
    if comments:
        evasions.append("html_comment")
        result.hidden_segments.extend(comments)
    hidden = [m.group(2).strip() for m in _HIDDEN_STYLE.finditer(text) if m.group(2).strip()]
    if hidden:
        evasions.append("css_hidden_text")
        result.hidden_segments.extend(hidden)

    # 6. Base64 payloads.
    for match in _BASE64_RUN.finditer(text):
        decoded = _decode_base64(match.group(1))
        if decoded:
            result.decoded_segments.append(decoded)
    if result.decoded_segments:
        evasions.append("base64_payload")

    # Collapse whitespace so "ignore    previous" still matches.
    text = re.sub(r"[ \t]+", " ", text)

    result.text = text
    result.evasions = evasions
    return result


def scan_views(norm: NormalizedText) -> list[tuple[str, str]]:
    """All the text views the rule engine should look at, labelled by origin."""
    views = [("text", norm.text)]
    views += [("hidden", seg) for seg in norm.hidden_segments]
    views += [("decoded", seg) for seg in norm.decoded_segments]
    return views
