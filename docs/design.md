# kube-triage-agent — v1 Design Document

## 1. Problem
When a Kubernetes pod fails (`CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`, `Pending`), on-call engineers repeat the same manual loop: describe the pod, scan events, pull current and previous container logs, correlate exit codes, and figure out what to check next.

`kube-triage-agent` automates evidence collection, secret redaction, deterministic failure classification, and structured AI root-cause triage through a single read-only CLI.

## 2. Scope (v1)
**In Scope:**
- Collecting a read-only `IncidentBundle` for a target pod (`namespace`, `pod_name`) via the Kubernetes Python client (pod spec/status, container states/exit codes, recent Events, last N lines of current and previous logs).
- Loading an `IncidentBundle` from a local JSON file (`--from-bundle`) for repeatable offline testing and demos.
- Redacting common secret patterns (tokens, passwords, keys, auth headers) before analysis or LLM calls.
- Deterministic heuristic rules for high-signal Kubernetes failure modes.
- Optional LLM triage using structured JSON schema outputs validated by Pydantic (supporting local Ollama and OpenAI-compatible APIs via `httpx`).
- Terminal (`rich`), JSON, and Markdown report outputs.

**Explicit Non-Goals (v1):**
- No cluster writes, restarts, patches, or automated remediation.
- No multi-cluster daemon or web UI (CLI-first).
- No autonomous multi-turn agent loops that execute arbitrary `kubectl` commands.

## 3. Architecture (4 Decoupled Layers)
```text
[collector.py] -> IncidentBundle -> [redactor.py] -> [analyzer.py] -> TriageReport -> [cli.py]
 (K8s API or       (Pydantic)        (Regex/Secret    (Heuristics +    (Pydantic)      (Typer +
 JSON fixture)                        scrubbing)       Optional LLM)                    Rich/JSON)
```

1. **`models.py` (Contracts):** Strict Pydantic models:
   - `ContainerStatusSummary`, `KubeEvent`, `IncidentBundle`
   - `TriageHypothesis` (cause, confidence, evidence_quotes, suggested_readonly_checks)
   - `TriageReport` (pod, namespace, detected_signals, primary_hypothesis, alternatives, next_commands)
2. **`collector.py` (Kubernetes I/O):** Uses the official `kubernetes` Python client to pull pod status, events, and bounded log tails (e.g., last 100 lines, capped by byte size), plus a loader for offline JSON fixtures.
3. **`redactor.py` (Security Boundary):** Pure function that masks secrets (`Authorization: Bearer ...`, `AKIA...`, JWTs, `password=...`, private key blocks) inside logs and event messages before anything leaves the process.
4. **`analyzer.py` (Triage Engine):**
   - **Stage A (Deterministic):** Rule checks on exit codes (`137` OOMKilled, `139` SIGSEGV), waiting reasons (`ImagePullBackOff`, `CreateContainerConfigError`), and scheduling events.
   - **Stage B (LLM Provider):** Sends the redacted `IncidentBundle` + Stage A signals with `temperature=0` and `TriageReport.model_json_schema()` to enforce structured output, then validates the response with Pydantic.
5. **`cli.py` (Interface):**
   - `kube-triage pod <name> -n <namespace> [--no-llm] [--provider ollama|openai] [--format text|json|markdown]`
   - `kube-triage bundle <path.json> [--no-llm]`

## 4. Milestones
- **M1:** Repo scaffold, `docs/DESIGN.md`, Day-1 GitHub Actions CI (`ruff` + `pytest`).
- **M2:** `models.py` + `redactor.py` + `analyzer.py` (deterministic heuristics) + sample incident JSON fixtures + unit tests.
- **M3:** `collector.py` (live Kubernetes client + mocked unit tests) + `cli.py` with `rich` output.
- **M4:** Structured LLM provider integration (Ollama local + OpenAI-compatible) with strict Pydantic validation and mocked HTTP tests.
- **M5:** Live end-to-end demo against a local `kind` cluster with intentionally broken manifests (`examples/broken-manifests/`) and polished `README.md`.