import re

from kube_triage_agent.models import (
    ContainerLogs,
    IncidentBundle,
)

_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+|bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        r"\1[REDACTED:BEARER]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_KEY]",
    ),
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"),
        r"\1[REDACTED:URL_SECRET]\3",
    ),
    (
        re.compile(
            r"(?i)((?:[a-z0-9_-]*_)?(?:password|passwd|pwd|secret|token|"
            r"api[_-]?key|client[_-]?secret|access[_-]?key)\b\s*[:=]\s*['\"]?)"
            r"(?!\[REDACTED:)([^\s'\",;]+)(['\"]?)"
        ),
        r"\1[REDACTED:SECRET]\3",
    ),
)


def redact_text(text: str) -> tuple[str, int]:
    """Redact known secret patterns from text and return (redacted_text, count)."""
    if not text:
        return text, 0

    redacted = text
    total_replacements = 0
    for pattern, replacement in _REDACTION_RULES:
        redacted, count = pattern.subn(replacement, redacted)
        total_replacements += count
    return redacted, total_replacements


def redact_bundle(bundle: IncidentBundle) -> tuple[IncidentBundle, int]:
    """Return a sanitized copy of an IncidentBundle and total secret count masked."""
    total = 0

    def _scrub(value: str | None) -> str | None:
        nonlocal total
        if value is None:
            return None
        cleaned, count = redact_text(value)
        total += count
        return cleaned

    clean_containers = [
        c.model_copy(update={"message": _scrub(c.message)}) for c in bundle.containers
    ]

    clean_events = [
        e.model_copy(update={"message": _scrub(e.message) or ""}) for e in bundle.events
    ]

    clean_logs = [
        ContainerLogs(
            container_name=log.container_name,
            current=_scrub(log.current) or "",
            previous=_scrub(log.previous) or "",
        )
        for log in bundle.logs
    ]

    sanitized = bundle.model_copy(
        update={
            "containers": clean_containers,
            "events": clean_events,
            "logs": clean_logs,
        }
    )
    return sanitized, total
