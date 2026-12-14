import re

from app.core.url_safety import URLSafetyError, validate_url_syntax

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_untrusted_text(raw_text: str, max_length: int = 25000) -> str:
    """Strip unsafe control characters and cap length for untrusted user submissions."""
    cleaned = CONTROL_CHARS_RE.sub("", raw_text or "")
    return cleaned.strip()[:max_length]


def is_safe_public_url(raw_url: str) -> tuple[bool, str]:
    """Syntactic & SSRF URL pre-check delegating to url_safety without duplicating rules."""
    try:
        validate_url_syntax(raw_url)
    except URLSafetyError as exc:
        return False, str(exc)

    return True, "Syntactically valid public URL."
