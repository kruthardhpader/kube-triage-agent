import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from kube_triage_agent.cli import app
from kube_triage_agent.llm import (
    LLMConfig,
    is_readonly_kubectl_command,
    triage_bundle,
)
from kube_triage_agent.models import IncidentBundle, TriageReport

FIXTURES_DIR = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _load_fixture(filename: str) -> IncidentBundle:
    raw = (FIXTURES_DIR / filename).read_text(encoding="utf-8")
    return IncidentBundle.model_validate_json(raw)


def _openai_json_response(content: str) -> httpx.Response:
    """Build a minimal OpenAI-compatible HTTP 200 chat completion response."""
    return httpx.Response(
        status_code=200,
        json={"choices": [{"message": {"content": content}}]},
    )


def test_triage_bundle_llm_sends_only_redacted_payload_and_merges_result() -> None:
    """Verify raw secrets never enter the outbound HTTP request and valid JSON enriches output."""
    bundle = _load_fixture("crashloop_with_secret.json")
    captured_body = ""
    captured_auth = ""

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_body, captured_auth
        captured_body = request.content.decode("utf-8")
        captured_auth = request.headers.get("Authorization", "")
        llm_payload = {
            "primary_hypothesis": {
                "cause": "API container crashed because the PostgreSQL database is unreachable.",
                "confidence": "high",
                "evidence_quotes": [
                    "ERROR: failed to connect to postgres://app:[REDACTED:URL_SECRET]@db:5432/orders"
                ],
                "suggested_readonly_checks": [
                    "kubectl get svc db -n triage-lab",
                    "kubectl get endpoints db -n triage-lab",
                ],
            },
            "alternative_hypotheses": [],
        }
        return _openai_json_response(json.dumps(llm_payload))

    cfg = LLMConfig(
        base_url="https://mock-llm.local/v1",
        model="test-model",
        api_key="test-key-123",
    )
    report = triage_bundle(
        bundle,
        use_llm=True,
        config=cfg,
        transport=httpx.MockTransport(_handler),
    )

    # Critical security invariant: raw password must never cross the HTTP boundary.
    assert "superSecret99" not in captured_body
    assert "[REDACTED:URL_SECRET]" in captured_body
    assert captured_auth == "Bearer test-key-123"

    # Enriched report preserves deterministic metadata while setting llm_used=True.
    assert report.llm_used is True
    assert report.redactions_applied == 1
    assert [s.code for s in report.detected_signals] == ["CRASH_LOOP"]
    assert "PostgreSQL" in report.primary_hypothesis.cause


def test_triage_bundle_llm_strips_markdown_code_fences() -> None:
    """Verify fenced ```json responses from local models still validate cleanly."""
    bundle = _load_fixture("oom_killed.json")
    fenced_content = (
        "```json\n"
        + json.dumps(
            {
                "primary_hypothesis": {
                    "cause": "Worker container exhausted its 16Mi cgroup memory cap.",
                    "confidence": "high",
                    "evidence_quotes": ["exit_code=137"],
                    "suggested_readonly_checks": ["kubectl top pod oom-pod -n triage-lab"],
                },
                "alternative_hypotheses": [],
            }
        )
        + "\n```"
    )

    transport = httpx.MockTransport(lambda _: _openai_json_response(fenced_content))
    report = triage_bundle(bundle, use_llm=True, transport=transport)

    assert report.llm_used is True
    assert "16Mi" in report.primary_hypothesis.cause


def test_triage_bundle_llm_filters_mutating_and_chained_commands() -> None:
    """Verify write operations and shell chaining are stripped from LLM suggestions."""
    assert is_readonly_kubectl_command("kubectl get pods -n triage-lab") is True
    assert is_readonly_kubectl_command("kubectl auth can-i get pods") is True
    assert is_readonly_kubectl_command("kubectl delete pod oom-pod -n triage-lab") is False
    assert is_readonly_kubectl_command("kubectl get pods && kubectl delete pod oom-pod") is False

    bundle = _load_fixture("oom_killed.json")
    llm_payload = {
        "primary_hypothesis": {
            "cause": "Container hit memory limit.",
            "confidence": "high",
            "evidence_quotes": ["OOMKilled"],
            "suggested_readonly_checks": [
                "kubectl get pod oom-pod -n triage-lab",
                "kubectl delete pod oom-pod -n triage-lab",
                "kubectl describe pod oom-pod; rm -rf /",
            ],
        },
        "alternative_hypotheses": [],
    }
    transport = httpx.MockTransport(lambda _: _openai_json_response(json.dumps(llm_payload)))
    report = triage_bundle(bundle, use_llm=True, transport=transport)

    assert report.primary_hypothesis.suggested_readonly_checks == [
        "kubectl get pod oom-pod -n triage-lab"
    ]


def test_triage_bundle_falls_back_cleanly_on_timeout_and_invalid_json() -> None:
    """Verify network timeouts and malformed LLM payloads fall back to deterministic output."""
    bundle = _load_fixture("oom_killed.json")

    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout", request=request)

    timeout_report = triage_bundle(
        bundle,
        use_llm=True,
        transport=httpx.MockTransport(_timeout_handler),
    )
    assert timeout_report.llm_used is False
    assert [s.code for s in timeout_report.detected_signals] == ["OOM_KILLED", "CRASH_LOOP"]

    bad_json_transport = httpx.MockTransport(lambda _: _openai_json_response("not valid json"))
    bad_json_report = triage_bundle(bundle, use_llm=True, transport=bad_json_transport)
    assert bad_json_report.llm_used is False
    assert "memory" in bad_json_report.primary_hypothesis.cause.lower()


def test_cli_bundle_supports_no_llm_and_llm_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify CLI --no-llm works directly and --llm keeps stdout valid JSON on fallback."""
    fixture_path = FIXTURES_DIR / "oom_killed.json"

    no_llm_result = runner.invoke(app, ["bundle", str(fixture_path), "--no-llm", "--json"])
    assert no_llm_result.exit_code == 0
    parsed = TriageReport.model_validate_json(no_llm_result.stdout)
    assert parsed.llm_used is False

    # Force LLM config to an unreachable port with a short timeout to exercise CLI fallback.
    monkeypatch.setenv("KUBE_TRIAGE_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("KUBE_TRIAGE_LLM_TIMEOUT", "0.5")

    fallback_result = runner.invoke(app, ["bundle", str(fixture_path), "--llm", "--json"])
    assert fallback_result.exit_code == 0
    fallback_parsed = TriageReport.model_validate_json(fallback_result.stdout)
    assert fallback_parsed.llm_used is False
