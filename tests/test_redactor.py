import pytest
from pydantic import ValidationError

from kube_triage_agent.models import (
    ContainerLogs,
    ContainerStatusSummary,
    IncidentBundle,
    KubeEvent,
)
from kube_triage_agent.redactor import redact_bundle, redact_text


def test_redact_text_masks_common_secret_patterns() -> None:
    jwt_sample = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    raw = (
        "Authorization: Bearer tok_live_abc123\n"
        f"jwt={jwt_sample}\n"
        "aws_key=AKIAIOSFODNN7EXAMPLE\n"
        "postgres://appuser:superSecret99@db.internal:5432/orders\n"
        'DB_PASSWORD="my-db-password"\n'
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
    )

    cleaned, count = redact_text(raw)

    assert count == 6
    assert "tok_live_abc123" not in cleaned
    assert "dozjgNryP4J3jVmNHl0w5N" not in cleaned
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "superSecret99" not in cleaned
    assert "my-db-password" not in cleaned
    assert "MIIEowIBAAKCAQEA" not in cleaned
    assert "[REDACTED:BEARER]" in cleaned
    assert "[REDACTED:JWT]" in cleaned
    assert "[REDACTED:AWS_KEY]" in cleaned
    assert "[REDACTED:URL_SECRET]" in cleaned
    assert "[REDACTED:SECRET]" in cleaned
    assert "[REDACTED:PRIVATE_KEY]" in cleaned


def test_redact_text_leaves_normal_logs_untouched() -> None:
    log = "ERROR: connection refused to postgres.prod.svc:5432 after 3 retries"
    cleaned, count = redact_text(log)
    assert cleaned == log
    assert count == 0


def test_redact_bundle_is_non_mutating() -> None:
    bundle = IncidentBundle(
        pod_name="payments-api-7f8b",
        namespace="prod",
        phase="Running",
        containers=[
            ContainerStatusSummary(
                name="api",
                image="ghcr.io/example/api:1.2.0",
                state="waiting",
                reason="CrashLoopBackOff",
                message="failed with api_key=sk_live_987654",
            )
        ],
        events=[
            KubeEvent(
                reason="BackOff",
                message="Back-off restarting failed container using Bearer secretToken123",
            )
        ],
        logs=[
            ContainerLogs(
                container_name="api",
                current="connecting to redis://default:redisPass42@cache:6379",
                previous="previous crash log: normal stacktrace",
            )
        ],
    )

    sanitized, count = redact_bundle(bundle)

    assert count == 3
    assert "sk_live_987654" not in (sanitized.containers[0].message or "")
    assert "secretToken123" not in sanitized.events[0].message
    assert "redisPass42" not in sanitized.logs[0].current
    assert "redisPass42" in bundle.logs[0].current


def test_models_reject_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        KubeEvent(
            reason="BackOff",
            message="restarting",
            unexpected_field="nope",  # type: ignore[call-arg]
        )
