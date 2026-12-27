"""Input validation, normalization, and privacy redaction for scam messages."""

import re
from typing import Tuple

MAX_DEFAULT_LENGTH = 2000
MIN_MESSAGE_LENGTH = 3

# Standalone 4-8 digit codes (OTPs / PINs)
_SENSITIVE_CODE_RE = re.compile(r"\b\d{4,8}\b")
# Control characters except newline/tab
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Collapse excessive whitespace
_MULTISPACE_RE = re.compile(r"[ \t]+")


def normalize_message(text: str, max_length: int = MAX_DEFAULT_LENGTH) -> str:
    """Validate and clean a user-submitted SMS or WhatsApp message."""
    if text is None:
        raise ValueError("Message cannot be empty.")

    cleaned = _CONTROL_CHARS_RE.sub("", text).strip()
    cleaned = _MULTISPACE_RE.sub(" ", cleaned)

    if len(cleaned) < MIN_MESSAGE_LENGTH:
        raise ValueError(f"Message must be at least {MIN_MESSAGE_LENGTH} characters long.")
    if len(cleaned) > max_length:
        raise ValueError(f"Message exceeds maximum allowed length of {max_length} characters.")

    return cleaned


def redact_sensitive_codes(text: str) -> str:
    """Mask 4-8 digit numeric sequences so OTP/PIN values are never echoed or logged."""
    return _SENSITIVE_CODE_RE.sub("[REDACTED_CODE]", text)


def build_safe_preview(text: str, max_chars: int = 240) -> str:
    """Return a truncated, digit-redacted preview suitable for API response only."""
    snippet = text[:max_chars]
    return redact_sensitive_codes(snippet)


def prepare_for_model(text: str) -> Tuple[str, str]:
    """Return (model_input_text, safe_redacted_preview)."""
    # Keep text close to raw format for SentencePiece multilingual tokenizer
    model_input = re.sub(r"\s+", " ", text).strip()
    return model_input, build_safe_preview(text)
