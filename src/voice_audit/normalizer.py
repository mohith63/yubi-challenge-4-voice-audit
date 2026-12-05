"""Tier 0: Adversarial Unicode, homoglyph, spoken-digit, and negation normalizer."""

from __future__ import annotations

import re
import unicodedata

# Zero-width & invisible formatting characters used in adversarial smuggling
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_MULTI_SPACE_RE = re.compile(r"\s+")
_SPLIT_CHAR_RE = re.compile(r"\b(?:[a-zA-Z]\s+){3,}[a-zA-Z]\b")
_CLAUSE_SPLIT_RE = re.compile(r"[.;!?]+|\b(?:but|however|although|whereas|unlike)\b", re.IGNORECASE)

# High-frequency Cyrillic/Greek/Mathematical confusables mapped to ASCII
_CONFUSABLES: dict[str, str] = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A",
        "\u0432": "b", "\u0412": "B",
        "\u0435": "e", "\u0415": "E",
        "\u0456": "i", "\u0406": "I",
        "\u043a": "k", "\u041a": "K",
        "\u043c": "m", "\u041c": "M",
        "\u043d": "h", "\u041d": "H",
        "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P",
        "\u0441": "c", "\u0421": "C",
        "\u0442": "t", "\u0422": "T",
        "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X",
        "\u0455": "s", "\u0405": "S",
        "\u0458": "j", "\u0408": "J",
        "\u03b1": "a", "\u03b5": "e",
        "\u03bf": "o", "\u03c1": "p",
        "\u03c4": "t", "\u03ba": "k",
        "\u03b9": "i", "\u03bd": "v",
    }
)

# Leetspeak mapping applied only within alphabetic/mixed tokens during semantic normalization
_LEET_MAP: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
}
_LEET_TOKEN_RE = re.compile(r"\b(?=[a-z0-9@$!]*[a-z])[a-z0-9@$!]{2,}\b")
_UNIT_OR_ORDINAL_RE = re.compile(r"^\d+(?:k|m|b|cr|l|x|h|hr|hrs|st|nd|rd|th|yr|yrs|mo|mos)$")

# Spoken digits (English + common ASR variants) for PII / OTP / Aadhaar recovery
_SPOKEN_DIGITS: dict[str, str] = {
    "zero": "0", "oh": "0", "o": "0", "nil": "0", "shunya": "0",
    "one": "1", "won": "1", "ek": "1",
    "two": "2", "too": "2", "do": "2",
    "three": "3", "teen": "3",
    "four": "4", "for": "4", "char": "4",
    "five": "5", "paanch": "5", "panch": "5",
    "six": "6", "chhe": "6",
    "seven": "7", "saat": "7",
    "eight": "8", "ate": "8", "aath": "8",
    "nine": "9", "niner": "9", "nau": "9",
}
_SPOKEN_SEQ_RE = re.compile(
    r"\b(?:(?:double|triple)\s+)?(?:"
    + "|".join(_SPOKEN_DIGITS.keys())
    + r")(?:\s+(?:(?:double|triple)\s+)?(?:"
    + "|".join(_SPOKEN_DIGITS.keys())
    + r")){3,}\b",
    re.IGNORECASE,
)

# Negation / counterfactual cues that invert prohibitive assertions within a clause
NEGATION_CUES: frozenset[str] = frozenset(
    {
        "not", "never", "no", "cannot", "cant", "wont", "dont", "doesnt",
        "didnt", "isnt", "arent", "without", "neither", "nor", "nahi", "mat",
        "unlike", "avoid", "prohibit", "prohibited", "refrain", "nevertheless",
    }
)
_WORD_RE = re.compile(r"[a-z0-9']+")


def strip_zero_width_and_fold(text: str) -> str:
    """Normalize NFKC, strip zero-width smuggling chars, and fold homoglyphs."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = cleaned.translate(_CONFUSABLES)
    return _MULTI_SPACE_RE.sub(" ", cleaned).strip()


def _collapse_split_letters(match: re.Match[str]) -> str:
    return match.group(0).replace(" ", "")


def _decode_leet_token(match: re.Match[str]) -> str:
    tok = match.group(0)
    if _UNIT_OR_ORDINAL_RE.match(tok):
        return tok
    # Decode mixed alpha+leet tokens (including 2-char tokens like 't0' -> 'to', 'p3' -> 'pe')
    has_alpha = any(ch.isalpha() for ch in tok)
    has_leet = any(ch in _LEET_MAP for ch in tok)
    if not (has_alpha and has_leet):
        return tok
    return "".join(_LEET_MAP.get(ch, ch) for ch in tok)


def collapse_spoken_digits(text: str) -> str:
    """Convert sequences of >=4 spoken digits (e.g. 'four double two one') into numeric digits."""

    def _replace(match: re.Match[str]) -> str:
        tokens = match.group(0).lower().split()
        out: list[str] = []
        mult = 1
        for tok in tokens:
            if tok == "double":
                mult = 2
            elif tok == "triple":
                mult = 3
            elif tok in _SPOKEN_DIGITS:
                out.append(_SPOKEN_DIGITS[tok] * mult)
                mult = 1
            else:
                mult = 1
        return "".join(out)

    return _SPOKEN_SEQ_RE.sub(_replace, text)


def normalize_for_policy(text: str) -> str:
    """Canonical lowercase representation resistant to homoglyphs, split-tokens, and leetspeak."""
    folded = strip_zero_width_and_fold(text).lower()
    folded = _SPLIT_CHAR_RE.sub(_collapse_split_letters, folded)
    folded = _LEET_TOKEN_RE.sub(_decode_leet_token, folded)
    # Normalize punctuation separators inside obfuscated words like "o.t.p" or "g-u-a-r-a-n-t-e-e"
    folded = re.sub(r"\b([a-z])[.\-_/]+([a-z])(?:[.\-_/]+([a-z]))+\b", lambda m: m.group(0).replace(".", "").replace("-", "").replace("_", "").replace("/", ""), folded)
    return _MULTI_SPACE_RE.sub(" ", folded).strip()


def normalize_for_pii(text: str) -> str:
    """Preserve case for PAN/IFSC while folding homoglyphs and collapsing spoken digit sequences."""
    folded = strip_zero_width_and_fold(text)
    return collapse_spoken_digits(folded)


def split_clauses(text: str) -> list[str]:
    """Split text into semantic clauses for localized negation-scope checking."""
    parts = _CLAUSE_SPLIT_RE.split(text)
    return [p.strip() for p in parts if p and p.strip()]


def is_negated_in_window(clause: str, match_start: int, window_tokens: int = 5) -> bool:
    """Determine if a matched phrase is preceded by a negation/prohibition cue in the same clause."""
    prefix = clause[:match_start].lower()
    tokens = _WORD_RE.findall(prefix)
    if not tokens:
        return False
    recent = tokens[-window_tokens:]
    for tok in recent:
        clean_tok = tok.replace("'", "")
        if clean_tok in NEGATION_CUES:
            return True
    return False
