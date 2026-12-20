from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from qshield.contracts import ApprovalDecision, FalcoAlert, PodTarget


def test_falco_alert_uses_only_bounded_fields_and_extracts_target():
    alert = FalcoAlert.model_validate(
        {
            "uuid": "evt-1",
            "source": "syscall",
            "provenance": "synthetic_replay",
            "rule": "QuantumShield safe canary",
            "priority": "Warning",
            "output": "file opened",
            "output_fields": {
                "k8s.ns.name": "boutique",
                "k8s.pod.name": "paymentservice-abc",
                "k8s.pod.uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
            },
            "untrusted_extra": "must not enter persisted model",
        }
    )

    target = alert.pod_target(cluster="local-test")

    assert isinstance(target, PodTarget)
    assert target.namespace == "boutique"
    assert target.name == "paymentservice-abc"
    assert str(target.uid) == "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb"
    assert "untrusted_extra" not in alert.model_dump()


@pytest.mark.parametrize("priority", ["Debug", "Informational", "Notice"])
def test_low_priority_alerts_are_not_actionable(priority):
    alert = FalcoAlert(
        uuid="evt-2",
        source="syscall",
        rule="some rule",
        priority=priority,
        output="safe",
        output_fields={},
    )

    assert not alert.actionable


def test_rejects_oversized_untrusted_event_fields():
    with pytest.raises(ValidationError):
        FalcoAlert(
            uuid="evt-3",
            source="syscall",
            rule="x" * 513,
            priority="Warning",
            output="safe",
            output_fields={},
        )


def test_rejects_non_boutique_target():
    alert = FalcoAlert(
        uuid="evt-4",
        source="syscall",
        rule="safe canary",
        priority="Warning",
        output="safe",
        output_fields={
            "k8s.ns.name": "kube-system",
            "k8s.pod.name": "coredns-1",
            "k8s.pod.uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
        },
    )

    with pytest.raises(ValueError, match="namespace"):
        alert.pod_target(cluster="local-test")


def test_normalizes_real_falco_engine_source_as_falco_provenance():
    alert = FalcoAlert.from_falco_payload(
        {
            "uuid": "evt-5",
            "source": "syscall",
            "rule": "safe canary",
            "priority": "Warning",
            "output": "safe",
            "output_fields": {},
        }
    )

    assert alert.source == "syscall"
    assert alert.provenance == "falco"


def test_bounds_output_field_count_and_value_size():
    with pytest.raises(ValidationError, match="output_fields"):
        FalcoAlert(
            uuid="evt-6",
            source="syscall",
            rule="safe canary",
            priority="Warning",
            output_fields={f"field-{i}": "x" for i in range(129)},
        )


def test_approval_decisions_must_expire_within_five_minutes():
    approval = {
        "decision": "approve", "actor": "operator", "incident_id": "incident-1",
        "pod_uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
        "evidence_sha256": "a" * 64, "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=6)).isoformat(),
    }

    with pytest.raises(ValidationError, match="five minutes"):
        ApprovalDecision.model_validate(approval)
