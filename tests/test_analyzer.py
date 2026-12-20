from pathlib import Path

from kube_triage_agent.analyzer import analyze_bundle
from kube_triage_agent.models import IncidentBundle, KubeEvent

# Resolve fixtures relative to this test file so pytest works from any working directory.
FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _load_fixture(filename: str) -> IncidentBundle:
    """Load and schema-validate an offline JSON incident fixture."""
    raw = (FIXTURES_DIR / filename).read_text(encoding="utf-8")
    # model_validate_json parses JSON and enforces our strict Pydantic contract in one step.
    return IncidentBundle.model_validate_json(raw)


def test_analyze_detects_oom_killed_over_crashloop() -> None:
    """Verify OOM_KILLED outranks CRASH_LOOP when both appear on the same container."""
    bundle = _load_fixture("oom_killed.json")

    report = analyze_bundle(bundle)

    signal_codes = [signal.code for signal in report.detected_signals]
    # Both signals should be captured, with OOM_KILLED ranked first.
    assert signal_codes == ["OOM_KILLED", "CRASH_LOOP"]
    assert report.primary_hypothesis.confidence == "high"
    assert "memory" in report.primary_hypothesis.cause.lower()
    # CRASH_LOOP should be preserved as an alternative hypothesis, not dropped.
    assert len(report.alternative_hypotheses) == 1
    assert report.llm_used is False


def test_analyze_detects_image_pull_backoff() -> None:
    """Verify invalid image tags produce an IMAGE_PULL_FAILURE diagnosis."""
    bundle = _load_fixture("image_pull_backoff.json")

    report = analyze_bundle(bundle)

    assert [signal.code for signal in report.detected_signals] == ["IMAGE_PULL_FAILURE"]
    assert report.primary_hypothesis.confidence == "high"
    assert "busybox:nonexistent-tag-999" in report.primary_hypothesis.cause


def test_analyze_detects_missing_secret_config_error() -> None:
    """Verify missing Secret references map to CONFIG_ERROR with the secret name preserved."""
    bundle = _load_fixture("missing_secret.json")

    report = analyze_bundle(bundle)

    assert [signal.code for signal in report.detected_signals] == ["CONFIG_ERROR"]
    assert report.primary_hypothesis.confidence == "high"
    assert "nonexistent-db-secret" in report.primary_hypothesis.cause


def test_analyze_detects_crashloop_and_redacts_secrets_in_evidence() -> None:
    """Verify secrets in crash logs are masked before entering the returned TriageReport."""
    bundle = _load_fixture("crashloop_with_secret.json")

    report = analyze_bundle(bundle)

    assert [signal.code for signal in report.detected_signals] == ["CRASH_LOOP"]
    assert report.redactions_applied == 1
    # Serialize the entire report to JSON to prove the raw password never leaked anywhere.
    serialized = report.model_dump_json()
    assert "superSecret99" not in serialized
    assert "[REDACTED:URL_SECRET]" in serialized


def test_analyze_detects_unschedulable_pod() -> None:
    """Verify pod-level FailedScheduling events are caught even with no container statuses."""
    bundle = IncidentBundle(
        pod_name="gpu-job-1",
        namespace="ml",
        phase="Pending",
        events=[
            KubeEvent(
                reason="FailedScheduling",
                message="0/1 nodes are available: 1 Insufficient memory.",
            )
        ],
    )

    report = analyze_bundle(bundle)

    assert [signal.code for signal in report.detected_signals] == ["UNSCHEDULABLE"]
    assert "Insufficient memory" in report.primary_hypothesis.cause


def test_analyze_returns_fallback_when_no_rules_match() -> None:
    """Verify unknown pod states return a safe low-confidence fallback instead of failing."""
    bundle = IncidentBundle(
        pod_name="mystery-pod",
        namespace="triage-lab",
        phase="Pending",
    )

    report = analyze_bundle(bundle)

    assert report.detected_signals == []
    assert report.primary_hypothesis.confidence == "low"
