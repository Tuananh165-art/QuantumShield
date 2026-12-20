from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS
from unittest.mock import Mock
from uuid import uuid4

import pytest

from qshield.contracts import ApprovalDecision, PodTarget
from qshield.mcp import containment_server as containment, k8s_server as k8s
from qshield.mcp.approval import ReleaseDecision, sign_approval


@pytest.fixture
def approval_case(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    key = b"test fixture key material".ljust(32, b".")
    monkeypatch.setattr(containment, "KEY_FILE", Mock(read_bytes=lambda: key))
    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4(), resource_version="7")
    approval = ApprovalDecision(decision="approve", actor="operator", incident_id=str(uuid4()), pod_uid=target.uid,
                                resource_version="7", evidence_sha256="a"*64, action="isolate_pod_network",
                                expires_at=(datetime.now(timezone.utc)+timedelta(minutes=2)).isoformat())
    meta = NS(uid=str(target.uid), name=target.name, namespace=target.namespace, resource_version="7",
              labels={"app": "paymentservice", k8s.STATE_LABEL: "active"})
    api = Mock(spec=["read_namespaced_pod", "patch_namespaced_pod"])
    api.read_namespaced_pod.return_value = NS(metadata=meta)
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    monkeypatch.setattr(containment, "core_api", lambda: api)
    return target, approval, key, api, meta


def test_patch_is_atomic_one_label_retry_and_separate_release(approval_case):
    target, approval, key, api, meta = approval_case
    digest = approval.evidence_sha256
    tag = sign_approval(key, target, approval, digest)

    def patch(name, namespace, body, **kwargs):
        assert kwargs["_content_type"] == "application/json-patch+json"
        assert (namespace, name) == ("boutique", "front")
        before = meta.labels[k8s.STATE_LABEL]
        after = "quarantined" if before == "active" else "active"
        assert body == [
            {"op": "test", "path": "/metadata/uid", "value": meta.uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": meta.resource_version},
            {"op": "test", "path": containment.LABEL_PATH, "value": before},
            {"op": "replace", "path": containment.LABEL_PATH, "value": after},
        ]
        meta.resource_version = str(int(meta.resource_version) + 1)
        meta.labels[k8s.STATE_LABEL] = after
        return NS(metadata=meta)

    api.patch_namespaced_pod.side_effect = patch
    assert containment.isolate_pod_network(target, approval, digest, tag)["status"] == "APPLIED_UNVERIFIED"
    assert containment.isolate_pod_network(target, approval, digest, tag)["status"] == "APPLIED_UNVERIFIED"
    api.patch_namespaced_pod.assert_called_once()
    with pytest.raises(ValueError, match="wrong approval"):
        containment.release_pod_isolation(target, approval, digest, tag)
    release_target = target.model_copy(update={"resource_version": "8"})
    release = ReleaseDecision.model_validate({**approval.model_dump(), "action": "release_pod_isolation",
                                             "resource_version": "8"})
    with pytest.raises(ValueError, match="HMAC"):
        containment.release_pod_isolation(release_target, release, digest, tag)
    result = containment.release_pod_isolation(release_target, release, digest, sign_approval(key, release_target, release, digest))
    assert result["status"] == "RELEASED_UNVERIFIED"
    assert result["network_state"] == "active" and api.patch_namespaced_pod.call_count == 2


def test_release_approval_cannot_extend_the_five_minute_window(approval_case):
    target, approval, *_ = approval_case
    with pytest.raises(ValueError, match="five minutes"):
        ReleaseDecision.model_validate({
            **approval.model_dump(), "action": "release_pod_isolation",
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=6)).isoformat(),
        })


def test_retry_after_patch_response_timeout_observes_quarantined_state(approval_case):
    target, approval, key, api, meta = approval_case
    digest = approval.evidence_sha256
    tag = sign_approval(key, target, approval, digest)

    def applied_but_timed_out(*args, **kwargs):
        meta.resource_version = "8"
        meta.labels[k8s.STATE_LABEL] = "quarantined"
        raise TimeoutError("API response was lost after the write")

    api.patch_namespaced_pod.side_effect = applied_but_timed_out
    uncertain = containment.isolate_pod_network(target, approval, digest, tag)
    assert uncertain["status"] == "APPLY_OUTCOME_UNKNOWN"
    assert uncertain["network_state"] == "unknown"

    api.patch_namespaced_pod.side_effect = AssertionError("retry must not patch an already quarantined Pod")
    result = containment.isolate_pod_network(target, approval, digest, tag)

    assert result["status"] == "APPLIED_UNVERIFIED"
    assert result["network_state"] == "quarantined"
    api.patch_namespaced_pod.assert_called_once()


@pytest.mark.parametrize("error", [PermissionError("denied"), FileNotFoundError("missing")])
def test_local_os_patch_errors_are_not_reported_as_unknown_outcomes(approval_case, error):
    target, approval, key, api, _ = approval_case
    api.patch_namespaced_pod.side_effect = error

    with pytest.raises(RuntimeError, match="pod JSON Patch failed"):
        containment.isolate_pod_network(
            target, approval, approval.evidence_sha256,
            sign_approval(key, target, approval, approval.evidence_sha256),
        )

    api.patch_namespaced_pod.assert_called_once()


def test_patch_throttling_is_resumable_without_losing_approval(approval_case):
    target, approval, key, api, meta = approval_case
    digest = approval.evidence_sha256
    tag = sign_approval(key, target, approval, digest)
    throttled = RuntimeError("rate limited")
    throttled.status = 429

    calls = 0

    def apply_after_retry(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise throttled
        meta.resource_version = "8"
        meta.labels[k8s.STATE_LABEL] = "quarantined"
        return NS(metadata=meta)

    api.patch_namespaced_pod.side_effect = apply_after_retry
    uncertain = containment.isolate_pod_network(target, approval, digest, tag)
    assert uncertain["status"] == "APPLY_OUTCOME_UNKNOWN"
    assert uncertain["network_state"] == "unknown"

    result = containment.isolate_pod_network(target, approval, digest, tag)
    assert result["status"] == "APPLIED_UNVERIFIED"
    assert result["network_state"] == "quarantined"
    assert api.patch_namespaced_pod.call_count == 2


def test_non_paymentservice_pod_cannot_be_quarantined(approval_case):
    target, approval, key, api, meta = approval_case
    meta.labels["app"] = "frontend"

    with pytest.raises(ValueError, match="paymentservice"):
        containment.isolate_pod_network(
            target, approval, approval.evidence_sha256,
            sign_approval(key, target, approval, approval.evidence_sha256),
        )

    api.patch_namespaced_pod.assert_not_called()


@pytest.mark.parametrize("failure", ["uid", "rv", "namespace", "cluster", "actor", "incident", "expiry", "digest", "token", "reject", "label"])
def test_invalid_request_never_patches(approval_case, failure):
    target, approval, key, api, meta = approval_case
    digest = approval.evidence_sha256
    tag = sign_approval(key, target, approval, digest)
    if failure == "uid":
        meta.uid = str(uuid4())
    elif failure == "rv":
        meta.resource_version = "11"
    elif failure in {"namespace", "cluster"}:
        target = target.model_copy(update={failure: "other"})
    elif failure in {"actor", "incident", "expiry", "reject"}:
        changes = {"actor": ("actor", "other"), "incident": ("incident_id", str(uuid4())),
                   "expiry": ("expires_at", "2020-01-01T00:00:00Z"), "reject": ("decision", "reject")}
        field, value = changes[failure]
        approval = approval.model_copy(update={field: value})
    elif failure == "digest":
        digest = "b" * 64
    elif failure == "token":
        tag = ""
    elif failure == "label":
        meta.labels = {}
    if failure in {"uid", "rv"}:
        result = containment.isolate_pod_network(target, approval, digest, tag)
        assert result["status"] == ("REJECTED_STALE_UID" if failure == "uid" else "REJECTED_STALE_RESOURCE_VERSION")
    else:
        with pytest.raises(ValueError):
            containment.isolate_pod_network(target, approval, digest, tag)
    api.patch_namespaced_pod.assert_not_called()


def test_non_ascii_approval_hmac_is_rejected_without_patching(approval_case):
    target, approval, _, api, _ = approval_case

    with pytest.raises(ValueError, match="HMAC"):
        containment.isolate_pod_network(target, approval, approval.evidence_sha256, "é")

    api.patch_namespaced_pod.assert_not_called()


def test_replaced_pod_during_patch_returns_stale_without_retry(approval_case):
    target, approval, key, api, meta = approval_case
    digest = approval.evidence_sha256
    tag = sign_approval(key, target, approval, digest)

    def conflict(*args, **kwargs):
        meta.uid = str(uuid4())
        error = RuntimeError()
        error.status = 422
        raise error

    api.patch_namespaced_pod.side_effect = conflict
    assert containment.isolate_pod_network(target, approval, digest, tag)["status"] == "REJECTED_STALE_UID"
    api.patch_namespaced_pod.assert_called_once()
