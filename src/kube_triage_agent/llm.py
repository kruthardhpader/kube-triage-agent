import json
import logging
import os
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kube_triage_agent.analyzer import analyze_bundle
from kube_triage_agent.models import IncidentBundle, TriageHypothesis, TriageReport
from kube_triage_agent.redactor import redact_bundle

logger = logging.getLogger(__name__)

# Strictly read-only kubectl subcommands permitted in LLM-generated suggestions.
_ALLOWED_KUBECTL_VERBS = frozenset(
    {"get", "describe", "logs", "top", "events", "explain", "version"}
)
# Reject shell metacharacters so an LLM cannot smuggle chained mutating commands.
_FORBIDDEN_SHELL_TOKENS = ("&&", "||", ";", "|", "$(", "`", "\n", "\r", ">", "<")

_SYSTEM_PROMPT = (
    "You are a senior Kubernetes SRE performing read-only pod failure triage. "
    "You will receive a redacted IncidentBundle and deterministic diagnostic signals. "
    "Ground every claim in the provided evidence—never invent metrics, logs, or events. "
    "Suggest ONLY read-only kubectl commands (get, describe, logs, top, events). "
    "Respond with a single JSON object matching this exact schema: "
    '{"primary_hypothesis": {"cause": str, "confidence": "high"|"medium"|"low", '
    '"evidence_quotes": [str], "suggested_readonly_checks": [str]}, '
    '"alternative_hypotheses": [...]}.'
)


class LLMConfig(BaseModel):
    """Connection settings for any OpenAI-compatible chat completions endpoint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    # Defaults target local Ollama so developers can test locally with zero API keys.
    base_url: str = "http://localhost:11434/v1"
    model: str = "llama3.2"
    api_key: str | None = None
    timeout_seconds: float = Field(default=20.0, gt=0)

    @classmethod
    def from_env(cls) -> "LLMConfig":
        """Build LLMConfig from KUBE_TRIAGE_LLM_* environment variables."""
        raw_timeout = os.getenv("KUBE_TRIAGE_LLM_TIMEOUT", "20.0")
        try:
            timeout = float(raw_timeout)
        except ValueError:
            timeout = 20.0

        return cls(
            base_url=os.getenv("KUBE_TRIAGE_LLM_BASE_URL", "http://localhost:11434/v1"),
            model=os.getenv("KUBE_TRIAGE_LLM_MODEL", "llama3.2"),
            api_key=os.getenv("KUBE_TRIAGE_LLM_API_KEY") or None,
            timeout_seconds=timeout,
        )


class _LLMTriagePayload(BaseModel):
    """Restricted response schema so the LLM cannot alter metadata or redaction counts."""

    model_config = ConfigDict(extra="forbid")

    primary_hypothesis: TriageHypothesis
    alternative_hypotheses: list[TriageHypothesis] = Field(default_factory=list)


def _strip_code_fences(raw_text: str) -> str:
    """Remove optional ```json ... ``` wrappers that some models emit around JSON."""
    cleaned = raw_text.strip()
    if not cleaned.startswith("```"):
        return cleaned

    lines = cleaned.splitlines()
    # Drop the opening ``` or ```json line and any matching closing ``` line.
    if len(lines) >= 2 and lines[-1].strip() == "```":
        return "\n".join(lines[1:-1]).strip()
    return "\n".join(lines[1:]).strip()


def is_readonly_kubectl_command(command: str) -> bool:
    """Return True only if command is a single, unchained, read-only kubectl invocation."""
    stripped = command.strip()
    if not stripped or any(token in stripped for token in _FORBIDDEN_SHELL_TOKENS):
        return False

    parts = stripped.split()
    if len(parts) < 2 or parts[0] != "kubectl":
        return False

    if parts[1] in _ALLOWED_KUBECTL_VERBS:
        return True
    # Permit `kubectl auth can-i ...` for read-only RBAC checks.
    return len(parts) >= 3 and parts[1] == "auth" and parts[2] == "can-i"


def _sanitize_hypothesis(
    hypothesis: TriageHypothesis,
    fallback_checks: list[str],
) -> TriageHypothesis:
    """Drop any mutating commands suggested by the LLM, falling back if none survive."""
    safe_checks = [
        cmd.strip()
        for cmd in hypothesis.suggested_readonly_checks
        if is_readonly_kubectl_command(cmd)
    ]
    return hypothesis.model_copy(
        update={"suggested_readonly_checks": safe_checks or fallback_checks}
    )


def _build_user_prompt(sanitized_bundle: IncidentBundle, base_report: TriageReport) -> str:
    """Combine the redacted bundle and deterministic signals into one grounded JSON prompt."""
    payload: dict[str, Any] = {
        "incident_bundle": sanitized_bundle.model_dump(mode="json"),
        "deterministic_signals": [s.model_dump(mode="json") for s in base_report.detected_signals],
        "deterministic_hypothesis": base_report.primary_hypothesis.model_dump(mode="json"),
    }
    return json.dumps(payload, indent=2)


def enrich_report_with_llm(
    bundle: IncidentBundle,
    base_report: TriageReport,
    *,
    config: LLMConfig | None = None,
    transport: httpx.BaseTransport | None = None,
) -> TriageReport:
    """Enrich a deterministic TriageReport with structured LLM reasoning, or fall back safely."""
    cfg = config or LLMConfig.from_env()

    # Defense in depth: re-scrub before serialization so secrets never leave the host.
    sanitized_bundle, _ = redact_bundle(bundle)

    endpoint = f"{cfg.base_url.rstrip('/')}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"

    request_body = {
        "model": cfg.model,
        # temperature=0 minimizes creative drift for incident diagnostics.
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": _build_user_prompt(sanitized_bundle, base_report)},
        ],
    }

    try:
        with httpx.Client(timeout=cfg.timeout_seconds, transport=transport) as client:
            response = client.post(endpoint, headers=headers, json=request_body)
            response.raise_for_status()
            data = response.json()

        raw_content = data["choices"][0]["message"]["content"]
        if not isinstance(raw_content, str):
            raise ValueError("LLM response content is not a string.")

        parsed = _LLMTriagePayload.model_validate_json(_strip_code_fences(raw_content))
    except (httpx.HTTPError, ValidationError, ValueError, KeyError, IndexError) as exc:
        # Never break operator workflows when an LLM endpoint is down, slow, or misconfigured.
        logger.warning("LLM enrichment failed (%s); falling back to deterministic report.", exc)
        return base_report

    fallback_checks = base_report.primary_hypothesis.suggested_readonly_checks
    safe_primary = _sanitize_hypothesis(parsed.primary_hypothesis, fallback_checks)
    safe_alternatives = [_sanitize_hypothesis(alt, []) for alt in parsed.alternative_hypotheses]

    # Preserve authoritative metadata, signals, and redaction counts from base_report.
    return TriageReport(
        pod_name=base_report.pod_name,
        namespace=base_report.namespace,
        detected_signals=base_report.detected_signals,
        primary_hypothesis=safe_primary,
        alternative_hypotheses=safe_alternatives,
        redactions_applied=base_report.redactions_applied,
        llm_used=True,
    )


def triage_bundle(
    bundle: IncidentBundle,
    *,
    use_llm: bool = False,
    config: LLMConfig | None = None,
    transport: httpx.BaseTransport | None = None,
) -> TriageReport:
    """Run deterministic analysis first, then optionally layer validated LLM reasoning on top."""
    base_report = analyze_bundle(bundle)
    if not use_llm:
        return base_report
    return enrich_report_with_llm(bundle, base_report, config=config, transport=transport)
