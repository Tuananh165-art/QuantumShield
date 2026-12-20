from types import SimpleNamespace as NS
from unittest.mock import Mock
from uuid import uuid4

import pytest
from pydantic import ValidationError

from qshield.contracts import PodTarget
from qshield.mcp import k8s_server as k8s


def test_inspect_reads_only_bound_pod_metadata_and_image_digests(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4())
    meta = NS(
        name=target.name, namespace=target.namespace, uid=str(target.uid), resource_version="7",
        labels={k8s.STATE_LABEL: "quarantined"},
    )
    pod = NS(metadata=meta, spec=NS(containers=[NS(name="app", image="registry/app")]),
             status=NS(phase="Running", container_statuses=[NS(
                 name="app", image_id="docker-pullable://registry/app@sha256:" + "a" * 64,
             )]))
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.return_value = pod
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    result = k8s.inspect_pod(target)
    assert result["target"]["resource_version"] == "7"
    assert result["network_state"] == "quarantined"
    assert result["images"] == [{"container": "app", "digest": "sha256:" + "a" * 64}]
    assert result["items"][0]["name"] == "pod" and not result["items"][0]["truncated"]
    assert api.read_namespaced_pod.call_count == 2
    pod.status.container_statuses[0].image_id = "sha256:" + "b" * 64
    api.reset_mock()
    api.read_namespaced_pod.return_value = pod
    local_result = k8s.inspect_pod(target)
    assert local_result["images"] == [{"container": "app", "digest": "sha256:" + "b" * 64}]
    other = NS(metadata=NS(**{**vars(meta), "uid": str(uuid4())}))
    api.read_namespaced_pod.side_effect = [pod, other]
    with pytest.raises(ValueError, match="STALE_UID"):
        k8s.inspect_pod(target)
    api.reset_mock()
    with pytest.raises(ValidationError):
        PodTarget.model_validate({**target.model_dump(), "namespace": "kube-system"})
    with pytest.raises(ValueError, match="outside"):
        k8s.inspect_pod(target.model_copy(update={"cluster": "other"}))
    assert not api.mock_calls


@pytest.mark.parametrize(
    "status,error_type",
    [(429, "retryable"), (503, "retryable"), (403, "permanent")],
)
def test_pod_lookup_classifies_transient_api_status_without_leaking_response(monkeypatch, status, error_type):
    from qshield.mcp.transport import RetryableMcpError

    class ApiFailure(Exception):
        def __init__(self, status):
            self.status = status

    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4())
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.side_effect = ApiFailure(status)
    monkeypatch.setattr(k8s, "core_api", lambda: api)

    error_class = RetryableMcpError if error_type == "retryable" else RuntimeError
    with pytest.raises(error_class, match="pod lookup failed") as raised:
        k8s.read_pod(target)

    assert str(status) not in str(raised.value)


@pytest.mark.parametrize(
    "error_name,error_type",
    [("ReadTimeoutError", "retryable"), ("ProtocolError", "retryable"), ("SSLError", "permanent")],
)
def test_pod_lookup_classifies_only_transient_urllib3_errors(monkeypatch, error_name, error_type):
    from qshield.mcp.transport import RetryableMcpError

    error_class = type(error_name, (Exception,), {"__module__": "urllib3.exceptions"})
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4())
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.side_effect = error_class("private connection failure")
    monkeypatch.setattr(k8s, "core_api", lambda: api)

    expected = RetryableMcpError if error_type == "retryable" else RuntimeError
    with pytest.raises(expected, match="pod lookup failed"):
        k8s.read_pod(target)


@pytest.mark.parametrize("error", [PermissionError("access denied"), FileNotFoundError("local file missing")])
def test_pod_lookup_does_not_retry_local_os_errors(monkeypatch, error):
    from qshield.mcp.transport import RetryableMcpError

    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4())
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.side_effect = error
    monkeypatch.setattr(k8s, "core_api", lambda: api)

    with pytest.raises(RuntimeError, match="pod lookup failed") as raised:
        k8s.read_pod(target)

    assert not isinstance(raised.value, RetryableMcpError)


def test_isolation_recheck_requires_quarantined_target_and_healthy_active_service_sibling(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="payment-target", uid=uuid4())
    sibling_uid = str(uuid4())

    def pod(name, uid, state):
        return NS(
            metadata=NS(
                name=name, namespace="boutique", uid=str(uid), resource_version="19",
                labels={"app": "paymentservice", k8s.STATE_LABEL: state},
            ),
            status=NS(
                phase="Running", pod_ip="10.42.0.3",
                pod_ips=[NS(ip="10.42.0.3"), NS(ip="2001:db8::3")],
                container_statuses=[NS(ready=True)],
            ),
        )

    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.side_effect = [
        pod(target.name, target.uid, "quarantined"),
        pod("payment-sibling", sibling_uid, "active"),
        pod(target.name, target.uid, "quarantined"),
    ]
    endpoint = NS(
        addresses=["10.42.0.3"],
        conditions=NS(ready=True),
        target_ref=NS(kind="Pod", uid=sibling_uid, name="payment-sibling"),
    )
    endpoint_v6 = NS(
        addresses=["2001:db8::3"],
        conditions=NS(ready=True),
        target_ref=NS(kind="Pod", uid=sibling_uid, name="payment-sibling"),
    )
    slices_api = Mock()
    slices_api.list_namespaced_endpoint_slice.return_value = NS(
        items=[NS(endpoints=[endpoint]), NS(endpoints=[endpoint_v6])], metadata=NS(_continue=None),
    )
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    monkeypatch.setattr(k8s, "discovery_api", lambda: slices_api)

    verified = k8s.verify_isolation_target(target, sibling_uid)

    assert verified == {
        "target_uid": str(target.uid), "target_resource_version": "19",
        "target_network_state": "quarantined", "service_excludes_target": True,
        "sibling_uid": sibling_uid, "sibling_active": True, "provenance": "kubernetes_api",
    }
    slices_api.list_namespaced_endpoint_slice.assert_called_once_with(
        "boutique", label_selector="kubernetes.io/service-name=paymentservice", limit=16,
        _request_timeout=k8s.TIMEOUT,
    )


def test_isolation_recheck_rejects_target_change_during_sibling_validation(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="payment-target", uid=uuid4())
    sibling_uid = str(uuid4())

    def pod(name, uid, state, version):
        return NS(
            metadata=NS(
                name=name, namespace="boutique", uid=str(uid), resource_version=version,
                labels={"app": "paymentservice", k8s.STATE_LABEL: state},
            ),
            status=NS(
                phase="Running", pod_ip="10.42.0.3", pod_ips=[NS(ip="10.42.0.3")],
                container_statuses=[NS(ready=True)],
            ),
        )

    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.side_effect = [
        pod(target.name, target.uid, "quarantined", "19"),
        pod("payment-sibling", sibling_uid, "active", "7"),
        pod(target.name, target.uid, "active", "20"),
    ]
    endpoint = NS(
        addresses=["10.42.0.3"],
        conditions=NS(ready=True),
        target_ref=NS(kind="Pod", uid=sibling_uid, name="payment-sibling"),
    )
    slices_api = Mock()
    slices_api.list_namespaced_endpoint_slice.return_value = NS(
        items=[NS(endpoints=[endpoint])], metadata=NS(_continue=None),
    )
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    monkeypatch.setattr(k8s, "discovery_api", lambda: slices_api)

    with pytest.raises(ValueError, match="REJECTED_STALE_RESOURCE_VERSION"):
        k8s.verify_isolation_target(target, sibling_uid)

    assert api.read_namespaced_pod.call_count == 3


def test_isolation_recheck_rejects_reopened_target_and_missing_service_sibling(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="payment-target", uid=uuid4())
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.return_value = NS(
        metadata=NS(name=target.name, namespace="boutique", uid=str(target.uid), resource_version="20",
                    labels={"app": "paymentservice", k8s.STATE_LABEL: "active"}),
        status=NS(phase="Running", container_statuses=[NS(ready=True)]),
    )
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    with pytest.raises(ValueError, match="not live, ready, and quarantined"):
        k8s.verify_isolation_target(target, str(uuid4()))
    api.read_namespaced_pod.assert_called_once()

    api.read_namespaced_pod.return_value.metadata.labels[k8s.STATE_LABEL] = "quarantined"
    target_endpoint = NS(
        conditions=NS(ready=False),
        target_ref=NS(kind="Pod", uid=str(target.uid), name=target.name),
    )
    sibling_uid = str(uuid4())
    sibling_endpoint = NS(
        conditions=NS(ready=True),
        target_ref=NS(kind="Pod", uid=sibling_uid, name="payment-sibling"),
    )
    slices_api = Mock()
    slices_api.list_namespaced_endpoint_slice.return_value = NS(
        items=[NS(endpoints=[target_endpoint, sibling_endpoint])], metadata=NS(_continue=None),
    )
    monkeypatch.setattr(k8s, "discovery_api", lambda: slices_api)
    with pytest.raises(ValueError, match="still publishes the quarantined target"):
        k8s.verify_isolation_target(target, sibling_uid)


@pytest.mark.parametrize(
    "change",
    [
        {"deletion_timestamp": "2026-12-10T00:00:00Z"},
        {"phase": "Pending"},
        {"container_ready": False},
    ],
    ids=["terminating", "not-running", "container-not-ready"],
)
def test_isolation_recheck_rejects_target_that_is_not_live_and_ready(monkeypatch, change):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="payment-target", uid=uuid4())
    status = NS(
        phase=change.get("phase", "Running"), pod_ip="10.42.0.3",
        pod_ips=[NS(ip="10.42.0.3")],
        container_statuses=[NS(ready=change.get("container_ready", True))],
    )
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.return_value = NS(
        metadata=NS(
            name=target.name, namespace=target.namespace, uid=str(target.uid), resource_version="19",
            labels={"app": "paymentservice", k8s.STATE_LABEL: "quarantined"},
            deletion_timestamp=change.get("deletion_timestamp"),
        ),
        status=status,
    )
    monkeypatch.setattr(k8s, "core_api", lambda: api)

    with pytest.raises(ValueError, match="not live, ready, and quarantined"):
        k8s.verify_isolation_target(target, str(uuid4()))

    api.read_namespaced_pod.assert_called_once()


def test_isolation_recheck_rejects_endpoint_without_pod_identity(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="payment-target", uid=uuid4())
    sibling_uid = str(uuid4())
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.return_value = NS(
        metadata=NS(name=target.name, namespace=target.namespace, uid=str(target.uid), resource_version="20",
                    labels={"app": "paymentservice", k8s.STATE_LABEL: "quarantined"}),
        status=NS(phase="Running", container_statuses=[NS(ready=True)]),
    )
    sibling_endpoint = NS(
        conditions=NS(ready=True),
        target_ref=NS(kind="Pod", uid=sibling_uid, name="payment-sibling"),
    )
    unattributed_endpoint = NS(conditions=NS(ready=True), target_ref=None)
    slices_api = Mock()
    slices_api.list_namespaced_endpoint_slice.return_value = NS(
        items=[NS(endpoints=[sibling_endpoint, unattributed_endpoint])], metadata=NS(_continue=None),
    )
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    monkeypatch.setattr(k8s, "discovery_api", lambda: slices_api)

    with pytest.raises(ValueError, match="unattributed endpoint"):
        k8s.verify_isolation_target(target, sibling_uid)

    api.read_namespaced_pod.assert_called_once()


def test_isolation_recheck_rejects_any_service_endpoint_other_than_the_verified_sibling(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="payment-target", uid=uuid4())
    sibling_uid, other_uid = str(uuid4()), str(uuid4())
    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.return_value = NS(
        metadata=NS(name=target.name, namespace=target.namespace, uid=str(target.uid), resource_version="20",
                    labels={"app": "paymentservice", k8s.STATE_LABEL: "quarantined"}),
        status=NS(phase="Running", container_statuses=[NS(ready=True)]),
    )
    endpoints = [
        NS(conditions=NS(ready=True), target_ref=NS(kind="Pod", uid=sibling_uid, name="payment-sibling")),
        NS(conditions=NS(ready=True), target_ref=NS(kind="Pod", uid=other_uid, name="other-payment-pod")),
    ]
    slices_api = Mock()
    slices_api.list_namespaced_endpoint_slice.return_value = NS(
        items=[NS(endpoints=endpoints)], metadata=NS(_continue=None),
    )
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    monkeypatch.setattr(k8s, "discovery_api", lambda: slices_api)

    with pytest.raises(ValueError, match="only the verified sibling"):
        k8s.verify_isolation_target(target, sibling_uid)

    api.read_namespaced_pod.assert_called_once()


def test_isolation_recheck_rejects_endpoint_ip_not_bound_to_sibling_pod(monkeypatch):
    monkeypatch.setenv("QS_CLUSTER_ID", "local")
    target = PodTarget(cluster="local", namespace="boutique", name="payment-target", uid=uuid4())
    sibling_uid = str(uuid4())

    def pod(name, uid, state, ip):
        return NS(
            metadata=NS(
                name=name, namespace="boutique", uid=str(uid), resource_version="19",
                labels={"app": "paymentservice", k8s.STATE_LABEL: state},
            ),
            status=NS(
                phase="Running", pod_ip=ip, pod_ips=[NS(ip=ip)],
                container_statuses=[NS(ready=True)],
            ),
        )

    api = Mock(spec=["read_namespaced_pod"])
    api.read_namespaced_pod.side_effect = [
        pod(target.name, target.uid, "quarantined", "10.42.0.2"),
        pod("payment-sibling", sibling_uid, "active", "10.42.0.3"),
    ]
    endpoint = NS(
        addresses=["10.42.0.99"],
        conditions=NS(ready=True),
        target_ref=NS(kind="Pod", uid=sibling_uid, name="payment-sibling"),
    )
    slices_api = Mock()
    slices_api.list_namespaced_endpoint_slice.return_value = NS(
        items=[NS(endpoints=[endpoint])], metadata=NS(_continue=None),
    )
    monkeypatch.setattr(k8s, "core_api", lambda: api)
    monkeypatch.setattr(k8s, "discovery_api", lambda: slices_api)

    with pytest.raises(ValueError, match="addresses do not match the live sibling Pod"):
        k8s.verify_isolation_target(target, sibling_uid)

    assert api.read_namespaced_pod.call_count == 2
