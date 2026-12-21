import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from kubernetes.client.exceptions import ApiException
from typer.testing import CliRunner

from kube_triage_agent.cli import app
from kube_triage_agent.collector import (
    collect_pod_bundle,
    is_pod_unhealthy,
    list_failing_pods,
)
from kube_triage_agent.models import IncidentBundle, TriageReport

FIXTURES_DIR = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _make_fake_pod(
    *,
    name: str,
    namespace: str = "triage-lab",
    phase: str = "Running",
    memory_limit: str | None = "16Mi",
    ready: bool = False,
    restart_count: int = 3,
    waiting_reason: str | None = "CrashLoopBackOff",
    waiting_message: str | None = "back-off restarting",
    last_term_reason: str | None = "OOMKilled",
    last_term_exit_code: int | None = 137,
) -> SimpleNamespace:
    """Build a lightweight fake V1Pod using SimpleNamespace (no real cluster needed)."""
    waiting = (
        SimpleNamespace(reason=waiting_reason, message=waiting_message)
        if waiting_reason is not None
        else None
    )
    running = SimpleNamespace() if waiting is None and phase == "Running" else None
    last_terminated = (
        SimpleNamespace(reason=last_term_reason, exit_code=last_term_exit_code)
        if last_term_reason is not None
        else None
    )
    limits = {"memory": memory_limit} if memory_limit else {}
    return SimpleNamespace(
        metadata=SimpleNamespace(name=name, namespace=namespace),
        spec=SimpleNamespace(
            node_name="local-control-plane",
            init_containers=None,
            containers=[
                SimpleNamespace(
                    name="worker",
                    resources=SimpleNamespace(limits=limits),
                )
            ],
        ),
        status=SimpleNamespace(
            phase=phase,
            init_container_statuses=None,
            container_statuses=[
                SimpleNamespace(
                    name="worker",
                    image="busybox:1.36",
                    ready=ready,
                    restart_count=restart_count,
                    state=SimpleNamespace(waiting=waiting, terminated=None, running=running),
                    last_state=SimpleNamespace(terminated=last_terminated),
                )
            ],
        ),
    )


class _FakeCoreV1Api:
    """Minimal stand-in for kubernetes.client.CoreV1Api for deterministic unit tests."""

    def __init__(
        self,
        pods: list[SimpleNamespace],
        events: list[SimpleNamespace] | None = None,
        previous_log: str | Exception = "",
    ) -> None:
        self._pods = {p.metadata.name: p for p in pods}
        self._events = events or []
        self._previous_log = previous_log
        self.last_field_selector: str | None = None

    def list_namespaced_pod(self, namespace: str) -> SimpleNamespace:
        return SimpleNamespace(items=list(self._pods.values()))

    def read_namespaced_pod(self, name: str, namespace: str) -> SimpleNamespace:
        return self._pods[name]

    def list_namespaced_event(
        self,
        namespace: str,
        field_selector: str | None = None,
    ) -> SimpleNamespace:
        self.last_field_selector = field_selector
        return SimpleNamespace(items=self._events)

    def read_namespaced_pod_log(
        self,
        name: str,
        namespace: str,
        container: str,
        previous: bool = False,
        tail_lines: int = 100,
        limit_bytes: int = 32_768,
    ) -> str:
        if previous:
            if isinstance(self._previous_log, Exception):
                raise self._previous_log
            return self._previous_log
        # Simulate Kubernetes 400 when container is currently waiting and has no active log stream.
        raise ApiException(status=400, reason="Bad Request")


def test_list_failing_pods_ignores_healthy_and_succeeded() -> None:
    healthy = _make_fake_pod(
        name="web-ok",
        phase="Running",
        ready=True,
        restart_count=0,
        waiting_reason=None,
        last_term_reason=None,
        last_term_exit_code=None,
    )
    completed_job = _make_fake_pod(
        name="nightly-job",
        phase="Succeeded",
        ready=False,
        restart_count=0,
        waiting_reason=None,
        last_term_reason=None,
        last_term_exit_code=None,
    )
    broken_oom = _make_fake_pod(name="oom-pod")
    pending_pod = _make_fake_pod(
        name="bad-image-pod", phase="Pending", waiting_reason="ErrImagePull"
    )

    assert is_pod_unhealthy(healthy) is False
    assert is_pod_unhealthy(completed_job) is False

    fake_api = _FakeCoreV1Api([healthy, completed_job, broken_oom, pending_pod])
    failing = list_failing_pods("triage-lab", api=fake_api)  # type: ignore[arg-type]

    assert failing == ["bad-image-pod", "oom-pod"]


def test_collect_pod_bundle_hydrates_status_events_and_logs() -> None:
    oom_pod = _make_fake_pod(name="oom-pod")
    event = SimpleNamespace(
        reason="BackOff",
        message="Back-off restarting failed container worker",
        type="Warning",
        count=None,  # Verify None count safely defaults to 1.
        last_timestamp=datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC),
        event_time=None,
    )
    fake_api = _FakeCoreV1Api(
        pods=[oom_pod],
        events=[event],
        previous_log="fatal error: out of memory",
    )

    bundle = collect_pod_bundle("oom-pod", "triage-lab", api=fake_api)  # type: ignore[arg-type]

    assert bundle.pod_name == "oom-pod"
    assert bundle.containers[0].memory_limit == "16Mi"
    assert bundle.containers[0].last_termination_exit_code == 137
    assert bundle.events[0].count == 1
    assert bundle.logs[0].previous == "fatal error: out of memory"
    assert fake_api.last_field_selector == "involvedObject.name=oom-pod,involvedObject.kind=Pod"


def test_collect_pod_bundle_reraises_rbac_forbidden_errors() -> None:
    pod = _make_fake_pod(name="oom-pod")
    fake_api = _FakeCoreV1Api(
        pods=[pod],
        previous_log=ApiException(status=403, reason="Forbidden"),
    )

    with pytest.raises(ApiException):
        collect_pod_bundle("oom-pod", "triage-lab", api=fake_api)  # type: ignore[arg-type]


def test_cli_bundle_command_json_redacts_secrets() -> None:
    fixture_path = FIXTURES_DIR / "crashloop_with_secret.json"
    result = runner.invoke(app, ["bundle", str(fixture_path), "--json"])

    assert result.exit_code == 0
    # Prove stdout is clean, schema-valid TriageReport JSON with secrets masked.
    report = TriageReport.model_validate_json(result.stdout)
    assert report.pod_name == "crashloop-pod"
    assert report.redactions_applied == 1
    assert "superSecret99" not in result.stdout
    assert "[REDACTED:URL_SECRET]" in result.stdout


def test_cli_scan_command_with_mocked_collector(monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = IncidentBundle.model_validate_json(
        (FIXTURES_DIR / "oom_killed.json").read_text(encoding="utf-8")
    )

    def _fake_list(namespace: str, *, context: str | None = None) -> list[str]:
        return ["oom-pod"]

    def _fake_collect(
        pod_name: str,
        namespace: str,
        *,
        context: str | None = None,
    ) -> IncidentBundle:
        return fixture

    # Monkeypatch the collector functions imported into cli.py so no real cluster is touched.
    monkeypatch.setattr("kube_triage_agent.cli.list_failing_pods", _fake_list)
    monkeypatch.setattr("kube_triage_agent.cli.collect_pod_bundle", _fake_collect)

    result = runner.invoke(app, ["scan", "-n", "triage-lab", "--json"])

    assert result.exit_code == 0
    data: list[dict[str, Any]] = json.loads(result.stdout)
    assert len(data) == 1
    assert data[0]["pod_name"] == "oom-pod"
    assert data[0]["detected_signals"][0]["code"] == "OOM_KILLED"
