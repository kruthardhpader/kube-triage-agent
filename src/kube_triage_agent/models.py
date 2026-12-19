from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ContainerStatusSummary(StrictModel):
    name: str
    image: str
    ready: bool = False
    restart_count: int = Field(default=0, ge=0)
    state: Literal["running", "waiting", "terminated", "unknown"] = "unknown"
    reason: str | None = None
    exit_code: int | None = None
    message: str | None = None
    last_termination_reason: str | None = None
    last_termination_exit_code: int | None = None
    memory_limit: str | None = None


class KubeEvent(StrictModel):
    reason: str
    message: str
    event_type: Literal["Normal", "Warning"] = "Warning"
    count: int = Field(default=1, ge=1)
    last_timestamp: str | None = None


class ContainerLogs(StrictModel):
    container_name: str
    current: str = ""
    previous: str = ""


class IncidentBundle(StrictModel):
    pod_name: str
    namespace: str
    phase: str = "Unknown"
    node_name: str | None = None
    containers: list[ContainerStatusSummary] = Field(default_factory=list)
    events: list[KubeEvent] = Field(default_factory=list)
    logs: list[ContainerLogs] = Field(default_factory=list)


class DiagnosticSignal(StrictModel):
    code: str
    severity: Literal["high", "medium", "low"]
    summary: str
    evidence: str


class TriageHypothesis(StrictModel):
    cause: str
    confidence: Literal["high", "medium", "low"]
    evidence_quotes: list[str] = Field(default_factory=list)
    suggested_readonly_checks: list[str] = Field(default_factory=list)


class TriageReport(StrictModel):
    pod_name: str
    namespace: str
    detected_signals: list[DiagnosticSignal] = Field(default_factory=list)
    primary_hypothesis: TriageHypothesis
    alternative_hypotheses: list[TriageHypothesis] = Field(default_factory=list)
    redactions_applied: int = Field(default=0, ge=0)
    llm_used: bool = False
