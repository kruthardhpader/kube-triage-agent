from pathlib import Path
from typing import Any, Literal

from kubernetes import client, config
from kubernetes.client.exceptions import ApiException
from kubernetes.config.config_exception import ConfigException

from kube_triage_agent.models import (
    ContainerLogs,
    ContainerStatusSummary,
    IncidentBundle,
    KubeEvent,
)

# Upper bounds on log retrieval so chatty pods cannot blow up CLI memory or LLM context.
DEFAULT_TAIL_LINES = 100
DEFAULT_LIMIT_BYTES = 32_768


def build_core_v1_api(context: str | None = None) -> client.CoreV1Api:
    """Create a read-only-intended CoreV1Api client from kubeconfig or in-cluster auth."""
    try:
        # Local development path: reads ~/.kube/config (e.g., kind-local, AKS, EKS).
        config.load_kube_config(context=context)
    except ConfigException as kube_err:
        if context is not None:
            # If the user explicitly asked for a context, do not silently fall back.
            raise kube_err
        try:
            # Fallback when running inside a Kubernetes Pod with a mounted ServiceAccount.
            config.load_incluster_config()
        except ConfigException:
            raise kube_err from None
    return client.CoreV1Api()


def _extract_memory_limits(pod: Any) -> dict[str, str]:
    """Map container name -> configured memory limit from the pod spec."""
    limits: dict[str, str] = {}
    spec = getattr(pod, "spec", None)
    if spec is None:
        return limits

    # Combine init containers and regular containers; either field may be None.
    spec_containers = list(getattr(spec, "init_containers", None) or []) + list(
        getattr(spec, "containers", None) or []
    )
    for container in spec_containers:
        resources = getattr(container, "resources", None)
        res_limits = getattr(resources, "limits", None) if resources else None
        if isinstance(res_limits, dict) and "memory" in res_limits:
            limits[container.name] = str(res_limits["memory"])
    return limits


def _parse_container_status(
    status: Any,
    memory_limits: dict[str, str],
) -> ContainerStatusSummary:
    """Translate a Kubernetes V1ContainerStatus object into our strict Pydantic model."""
    state_name: Literal["running", "waiting", "terminated", "unknown"] = "unknown"
    reason: str | None = None
    exit_code: int | None = None
    message: str | None = None

    state = getattr(status, "state", None)
    if state is not None:
        if getattr(state, "waiting", None) is not None:
            state_name = "waiting"
            reason = state.waiting.reason
            message = state.waiting.message
        elif getattr(state, "terminated", None) is not None:
            state_name = "terminated"
            reason = state.terminated.reason
            exit_code = state.terminated.exit_code
            message = state.terminated.message
        elif getattr(state, "running", None) is not None:
            state_name = "running"

    # Preserve last_state.terminated so OOMKilled (exit 137) is still visible during backoff.
    last_reason: str | None = None
    last_exit_code: int | None = None
    last_state = getattr(status, "last_state", None)
    if last_state is not None and getattr(last_state, "terminated", None) is not None:
        last_reason = last_state.terminated.reason
        last_exit_code = last_state.terminated.exit_code

    return ContainerStatusSummary(
        name=status.name,
        image=status.image or "unknown",
        ready=bool(getattr(status, "ready", False)),
        restart_count=max(0, int(getattr(status, "restart_count", 0) or 0)),
        state=state_name,
        reason=reason,
        exit_code=exit_code,
        message=message,
        last_termination_reason=last_reason,
        last_termination_exit_code=last_exit_code,
        memory_limit=memory_limits.get(status.name),
    )


def _parse_event(event: Any) -> KubeEvent:
    """Translate a Kubernetes CoreV1Event into our strict KubeEvent model."""
    raw_type = getattr(event, "type", None)
    event_type: Literal["Normal", "Warning"] = "Normal" if raw_type == "Normal" else "Warning"

    # Legacy events populate last_timestamp; newer events may populate event_time instead.
    ts = getattr(event, "last_timestamp", None) or getattr(event, "event_time", None)
    timestamp_str = ts.isoformat() if hasattr(ts, "isoformat") else (str(ts) if ts else None)

    return KubeEvent(
        reason=getattr(event, "reason", None) or "Unknown",
        message=getattr(event, "message", None) or "",
        event_type=event_type,
        # Modern Kubernetes events can leave count as None; clamp to >= 1 to match models.py.
        count=max(1, int(getattr(event, "count", None) or 1)),
        last_timestamp=timestamp_str,
    )


def _fetch_bounded_log(
    api: client.CoreV1Api,
    pod_name: str,
    namespace: str,
    container_name: str,
    *,
    previous: bool,
    tail_lines: int,
    limit_bytes: int,
) -> str:
    """Fetch bounded current or previous logs, ignoring expected 400/404 absence errors."""
    try:
        raw = api.read_namespaced_pod_log(
            name=pod_name,
            namespace=namespace,
            container=container_name,
            previous=previous,
            tail_lines=tail_lines,
            limit_bytes=limit_bytes,
        )
        return raw if isinstance(raw, str) else ""
    except ApiException as exc:
        # 400 happens when a container never started (ImagePullBackOff) or has no previous run.
        # 404 happens if the pod was evicted/deleted mid-collection.
        # Re-raise 401/403 so missing RBAC permissions surface clearly to the operator.
        if exc.status in (400, 404):
            return ""
        raise


def is_pod_unhealthy(pod: Any) -> bool:
    """Return True if a V1Pod shows failure, scheduling, or container instability signals."""
    status = getattr(pod, "status", None)
    phase = getattr(status, "phase", None) or "Unknown"

    # Completed Jobs (Succeeded) are expected to have non-ready terminated containers.
    if phase == "Succeeded":
        return False
    if phase in {"Failed", "Pending", "Unknown"}:
        return True

    all_statuses = list(getattr(status, "init_container_statuses", None) or []) + list(
        getattr(status, "container_statuses", None) or []
    )
    for cs in all_statuses:
        state = getattr(cs, "state", None)
        if state is not None:
            waiting = getattr(state, "waiting", None)
            if waiting is not None and getattr(waiting, "reason", None):
                return True
            terminated = getattr(state, "terminated", None)
            if terminated is not None and getattr(terminated, "exit_code", 0) not in (None, 0):
                return True

        last_state = getattr(cs, "last_state", None)
        last_term = getattr(last_state, "terminated", None) if last_state else None
        if not getattr(cs, "ready", False):
            return True
        if last_term is not None and getattr(last_term, "exit_code", 0) not in (None, 0):
            # Catch flapping containers that happened to be briefly Ready during the poll.
            if int(getattr(cs, "restart_count", 0) or 0) > 0:
                return True

    return False


def list_failing_pods(
    namespace: str,
    *,
    context: str | None = None,
    api: client.CoreV1Api | None = None,
) -> list[str]:
    """List sorted names of unhealthy pods in a namespace using a single read-only LIST call."""
    core_v1 = api or build_core_v1_api(context=context)
    pod_list = core_v1.list_namespaced_pod(namespace=namespace)
    failing = [
        pod.metadata.name
        for pod in (getattr(pod_list, "items", None) or [])
        if is_pod_unhealthy(pod)
    ]
    return sorted(failing)


def collect_pod_bundle(
    pod_name: str,
    namespace: str,
    *,
    context: str | None = None,
    tail_lines: int = DEFAULT_TAIL_LINES,
    limit_bytes: int = DEFAULT_LIMIT_BYTES,
    api: client.CoreV1Api | None = None,
) -> IncidentBundle:
    """Collect pod status, scoped events, and bounded logs into an IncidentBundle."""
    core_v1 = api or build_core_v1_api(context=context)

    # 1. Read pod spec & status.
    pod = core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
    memory_limits = _extract_memory_limits(pod)

    pod_status = getattr(pod, "status", None)
    raw_statuses = list(getattr(pod_status, "init_container_statuses", None) or []) + list(
        getattr(pod_status, "container_statuses", None) or []
    )
    containers = [_parse_container_status(cs, memory_limits) for cs in raw_statuses]

    # 2. Read events filtered server-side to this specific pod.
    field_selector = f"involvedObject.name={pod_name},involvedObject.kind=Pod"
    event_list = core_v1.list_namespaced_event(
        namespace=namespace,
        field_selector=field_selector,
    )
    events = [_parse_event(ev) for ev in (getattr(event_list, "items", None) or [])]

    # 3. Read bounded current and previous logs per container.
    logs: list[ContainerLogs] = []
    for container in containers:
        current_log = _fetch_bounded_log(
            core_v1,
            pod_name,
            namespace,
            container.name,
            previous=False,
            tail_lines=tail_lines,
            limit_bytes=limit_bytes,
        )
        previous_log = _fetch_bounded_log(
            core_v1,
            pod_name,
            namespace,
            container.name,
            previous=True,
            tail_lines=tail_lines,
            limit_bytes=limit_bytes,
        )
        if current_log or previous_log:
            logs.append(
                ContainerLogs(
                    container_name=container.name,
                    current=current_log,
                    previous=previous_log,
                )
            )

    pod_spec = getattr(pod, "spec", None)
    return IncidentBundle(
        pod_name=pod.metadata.name,
        namespace=pod.metadata.namespace or namespace,
        phase=getattr(pod_status, "phase", None) or "Unknown",
        node_name=getattr(pod_spec, "node_name", None),
        containers=containers,
        events=events,
        logs=logs,
    )


def load_bundle_from_file(path: Path) -> IncidentBundle:
    """Load and validate an offline IncidentBundle JSON file."""
    raw = path.read_text(encoding="utf-8")
    return IncidentBundle.model_validate_json(raw)
