from kube_triage_agent.models import (
    ContainerStatusSummary,
    DiagnosticSignal,
    IncidentBundle,
    TriageHypothesis,
    TriageReport,
)
from kube_triage_agent.redactor import redact_bundle

# Type alias for a single rule match: (priority_rank, signal, hypothesis).
# Lower priority_rank wins as primary_hypothesis (1 = most specific root cause).
_Candidate = tuple[int, DiagnosticSignal, TriageHypothesis]


def _last_log_line(bundle: IncidentBundle, container_name: str) -> str | None:
    """Return the final non-empty log line for a container, preferring previous logs."""
    for log in bundle.logs:
        if log.container_name != container_name:
            continue
        # In CrashLoopBackOff, the current container is often waiting to restart,
        # so the actual crash message usually lives in the previous container's logs.
        raw = log.previous or log.current
        lines = [line.strip() for line in raw.splitlines() if line.strip()]
        if lines:
            # Cap at 200 chars so a single minified JSON/stack line cannot bloat the report.
            return lines[-1][:200]
    return None


def _check_oom(
    bundle: IncidentBundle,
    container: ContainerStatusSummary,
) -> _Candidate | None:
    """Detect Linux OOM killer terminations across both current and prior container states."""
    # Exit code 137 = 128 + 9 (SIGKILL), which the Linux kernel sends on cgroup OOM.
    # Checking both current and last_termination handles pods already in CrashLoopBackOff.
    is_oom = (
        container.reason == "OOMKilled"
        or container.last_termination_reason == "OOMKilled"
        or container.exit_code == 137
        or container.last_termination_exit_code == 137
    )
    if not is_oom:
        return None

    limit = container.memory_limit or "unspecified"
    exit_code = container.last_termination_exit_code or container.exit_code or 137
    evidence = (
        f"container={container.name} reason=OOMKilled "
        f"exit_code={exit_code} memory_limit={limit}"
    )
    signal = DiagnosticSignal(
        code="OOM_KILLED",
        severity="high",
        summary=f"Container '{container.name}' exceeded its memory limit ({limit}).",
        evidence=evidence,
    )
    hypothesis = TriageHypothesis(
        cause=(
            f"Container '{container.name}' exceeded its configured memory limit ({limit}) "
            "and was terminated by the Linux OOM killer (exit code 137)."
        ),
        confidence="high",
        evidence_quotes=[evidence],
        # Every suggested command is strictly read-only to match our zero-mutation policy.
        suggested_readonly_checks=[
            f"kubectl describe pod {bundle.pod_name} -n {bundle.namespace}",
            f"kubectl top pod {bundle.pod_name} -n {bundle.namespace} --containers",
            (
                f"kubectl logs {bundle.pod_name} -n {bundle.namespace} "
                f"-c {container.name} --previous --tail=50"
            ),
        ],
    )
    # Priority 1: OOM is a concrete root cause and must outrank generic CrashLoopBackOff.
    return (1, signal, hypothesis)


def _check_image_pull(
    bundle: IncidentBundle,
    container: ContainerStatusSummary,
) -> _Candidate | None:
    """Detect container registry or image tag pull failures."""
    # Using a set literal gives O(1) membership lookup and clean readability.
    if container.reason not in {"ImagePullBackOff", "ErrImagePull", "InvalidImageName"}:
        return None

    evidence = f"container={container.name} image={container.image} reason={container.reason}"
    quotes = [evidence]
    if container.message:
        quotes.append(container.message)

    signal = DiagnosticSignal(
        code="IMAGE_PULL_FAILURE",
        severity="high",
        summary=f"Container '{container.name}' failed to pull image '{container.image}'.",
        evidence=container.message or evidence,
    )
    hypothesis = TriageHypothesis(
        cause=(
            f"Kubernetes cannot pull image '{container.image}' for container '{container.name}'. "
            "The tag may not exist, the registry may be unreachable, or imagePullSecrets may be "
            "missing."
        ),
        confidence="high",
        evidence_quotes=quotes,
        suggested_readonly_checks=[
            f"kubectl describe pod {bundle.pod_name} -n {bundle.namespace}",
            (
                f"kubectl get events -n {bundle.namespace} "
                f"--field-selector involvedObject.name={bundle.pod_name}"
            ),
        ],
    )
    return (2, signal, hypothesis)


def _check_config_error(
    bundle: IncidentBundle,
    container: ContainerStatusSummary,
) -> _Candidate | None:
    """Detect startup failures caused by missing Secrets, ConfigMaps, or invalid env refs."""
    if container.reason not in {"CreateContainerConfigError", "CreateContainerError"}:
        return None

    detail = container.message or "container configuration reference failed"
    evidence = f"container={container.name} reason={container.reason} message={detail}"
    signal = DiagnosticSignal(
        code="CONFIG_ERROR",
        severity="high",
        summary=f"Container '{container.name}' failed startup config resolution.",
        evidence=evidence,
    )
    hypothesis = TriageHypothesis(
        cause=(
            f"Container '{container.name}' cannot start due to invalid configuration or a "
            f"missing Secret/ConfigMap reference: {detail}"
        ),
        confidence="high",
        evidence_quotes=[evidence],
        suggested_readonly_checks=[
            f"kubectl describe pod {bundle.pod_name} -n {bundle.namespace}",
            f"kubectl get secrets,configmaps -n {bundle.namespace}",
        ],
    )
    return (3, signal, hypothesis)


def _check_unschedulable(bundle: IncidentBundle) -> _Candidate | None:
    """Detect pod-level scheduling failures reported via Kubernetes Warning events."""
    # Unschedulable pods never reach container creation, so the evidence lives in pod events
    # rather than container statuses.
    for event in bundle.events:
        if event.reason != "FailedScheduling":
            continue
        signal = DiagnosticSignal(
            code="UNSCHEDULABLE",
            severity="high",
            summary="Pod could not be scheduled onto any cluster node.",
            evidence=event.message,
        )
        hypothesis = TriageHypothesis(
            cause=(
                "The Kubernetes scheduler could not place this pod on any node due to "
                f"resource constraints, taints, or affinity rules: {event.message}"
            ),
            confidence="high",
            evidence_quotes=[event.message],
            suggested_readonly_checks=[
                f"kubectl describe pod {bundle.pod_name} -n {bundle.namespace}",
                "kubectl describe nodes",
            ],
        )
        return (4, signal, hypothesis)
    return None


def _check_crash_loop(
    bundle: IncidentBundle,
    container: ContainerStatusSummary,
) -> _Candidate | None:
    """Detect containers repeatedly exiting with a non-zero exit code."""
    exit_code = container.last_termination_exit_code or container.exit_code
    is_crashing = container.reason == "CrashLoopBackOff" or (
        container.restart_count > 0 and exit_code not in (None, 0)
    )
    if not is_crashing:
        return None

    evidence = (
        f"container={container.name} reason={container.reason or 'Terminated'} "
        f"restarts={container.restart_count} exit_code={exit_code}"
    )
    quotes = [evidence]
    last_line = _last_log_line(bundle, container.name)
    if last_line:
        quotes.append(last_line)

    signal = DiagnosticSignal(
        code="CRASH_LOOP",
        severity="high",
        summary=(
            f"Container '{container.name}' is repeatedly crashing "
            f"(restarts={container.restart_count}, exit_code={exit_code})."
        ),
        evidence=last_line or evidence,
    )
    hypothesis = TriageHypothesis(
        cause=(
            f"Container '{container.name}' is exiting with code {exit_code} and entering "
            "CrashLoopBackOff. Check the application logs and startup configuration."
        ),
        # Higher confidence when we have a concrete crash log line to back up the exit code.
        confidence="high" if last_line else "medium",
        evidence_quotes=quotes,
        suggested_readonly_checks=[
            (
                f"kubectl logs {bundle.pod_name} -n {bundle.namespace} "
                f"-c {container.name} --previous --tail=100"
            ),
            f"kubectl describe pod {bundle.pod_name} -n {bundle.namespace}",
        ],
    )
    # Priority 5: Lowest priority because CrashLoopBackOff is often a symptom of OOM or config.
    return (5, signal, hypothesis)


def analyze_bundle(bundle: IncidentBundle) -> TriageReport:
    """Redact secrets and run deterministic failure heuristics on an IncidentBundle."""
    # Defense in depth: always sanitize before any rule extracts log lines or event messages.
    sanitized, redactions_applied = redact_bundle(bundle)
    candidates: list[_Candidate] = []

    # Run all container-level rules independently so overlapping signals are all preserved.
    container_checkers = (
        _check_oom,
        _check_image_pull,
        _check_config_error,
        _check_crash_loop,
    )
    for container in sanitized.containers:
        for checker in container_checkers:
            match = checker(sanitized, container)
            if match is not None:
                candidates.append(match)

    # Run pod-level rules (events that apply before any container starts).
    sched_match = _check_unschedulable(sanitized)
    if sched_match is not None:
        candidates.append(sched_match)

    # Sort ascending by priority_rank (item[0]) so the strongest root cause sits at index 0.
    candidates.sort(key=lambda item: item[0])

    # Safe fallback: never crash or invent a root cause when no heuristic matches.
    if not candidates:
        fallback = TriageHypothesis(
            cause="No deterministic failure signature matched the collected pod evidence.",
            confidence="low",
            evidence_quotes=[f"pod_phase={sanitized.phase}"],
            suggested_readonly_checks=[
                f"kubectl describe pod {sanitized.pod_name} -n {sanitized.namespace}",
                (
                    f"kubectl get events -n {sanitized.namespace} "
                    f"--field-selector involvedObject.name={sanitized.pod_name}"
                ),
            ],
        )
        return TriageReport(
            pod_name=sanitized.pod_name,
            namespace=sanitized.namespace,
            detected_signals=[],
            primary_hypothesis=fallback,
            alternative_hypotheses=[],
            redactions_applied=redactions_applied,
            llm_used=False,
        )

    signals = [signal for _, signal, _ in candidates]
    hypotheses = [hypothesis for _, _, hypothesis in candidates]

    return TriageReport(
        pod_name=sanitized.pod_name,
        namespace=sanitized.namespace,
        detected_signals=signals,
        primary_hypothesis=hypotheses[0],
        alternative_hypotheses=hypotheses[1:],
        redactions_applied=redactions_applied,
        llm_used=False,
    )