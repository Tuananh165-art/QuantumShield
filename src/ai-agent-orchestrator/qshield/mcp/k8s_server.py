import base64
import hashlib
import os
import re
from functools import lru_cache

from qshield.contracts import PodTarget
from qshield.evidence import canonical_json

from .transport import RetryableMcpError, serve

STATE_LABEL = "quantumshield.io/network-state"
EVENT_LIMIT = 32
LOG_BYTES = 16_384
CONTAINER_LIMIT = 8
TIMEOUT = 10
_RETRYABLE_K8S_TRANSPORT_ERRORS = {
    "ConnectTimeoutError", "MaxRetryError", "NewConnectionError", "ProtocolError", "ReadTimeoutError",
}


class StalePod(ValueError):
    pass


def _raise_api_error(error: Exception, message: str) -> None:
    status = getattr(error, "status", None)
    module = type(error).__module__.split(".", maxsplit=1)[0]
    if (status == 408 or status == 429 or isinstance(status, int) and status >= 500
            or isinstance(error, (TimeoutError, ConnectionError))
            or module == "urllib3" and type(error).__name__ in _RETRYABLE_K8S_TRANSPORT_ERRORS):
        raise RetryableMcpError(message) from None
    raise RuntimeError(message) from None


@lru_cache(maxsize=1)
def core_api():
    from kubernetes import client, config

    config.load_incluster_config()
    return client.CoreV1Api()


@lru_cache(maxsize=1)
def discovery_api():
    from kubernetes import client

    return client.DiscoveryV1Api(core_api().api_client)


def check_identity(target: PodTarget, pod) -> None:
    meta = pod.metadata
    if (meta.namespace, meta.name, meta.uid) != (target.namespace, target.name, str(target.uid)):
        raise StalePod("REJECTED_STALE_UID")
    if not meta.resource_version or (target.resource_version and target.resource_version != meta.resource_version):
        raise StalePod("REJECTED_STALE_RESOURCE_VERSION")


def read_pod(target: PodTarget):
    if target.namespace != "boutique" or target.cluster != os.getenv("QS_CLUSTER_ID", "local"):
        raise ValueError("target outside the configured cluster or namespace")
    try:
        pod = core_api().read_namespaced_pod(target.name, target.namespace, _request_timeout=TIMEOUT)
    except Exception as exc:
        _raise_api_error(exc, "pod lookup failed")
    check_identity(target, pod)
    return pod


def _require_live_quarantined_payment_pod(pod) -> dict:
    labels = pod.metadata.labels or {}
    containers = pod.status.container_statuses or []
    if (labels.get("app") != "paymentservice"
            or labels.get(STATE_LABEL) != "quarantined"
            or getattr(pod.metadata, "deletion_timestamp", None) is not None
            or pod.status.phase != "Running"
            or not containers or not all(container.ready for container in containers)):
        raise ValueError("target Pod is not live, ready, and quarantined")
    return labels


def snapshot(target: PodTarget) -> tuple[PodTarget, dict, list[dict]]:
    pod = read_pod(target)
    bound = target.model_copy(update={"resource_version": pod.metadata.resource_version})
    containers = pod.spec.containers[:CONTAINER_LIMIT]
    image_ids = {item.name: item.image_id for item in pod.status.container_statuses or []}
    spec = {
        "target": bound.model_dump(mode="json"),
        "phase": pod.status.phase,
        "network_state": (pod.metadata.labels or {}).get(STATE_LABEL),
        "containers": [
            {"name": item.name, "image": item.image, "image_id": image_ids.get(item.name)}
            for item in containers
        ],
    }
    api = core_api()
    try:
        events = api.list_namespaced_event(
            target.namespace, field_selector=f"involvedObject.uid={target.uid}",
            limit=EVENT_LIMIT, _request_timeout=TIMEOUT,
        )
        event_data = [
            {"type": item.type, "reason": item.reason, "count": item.count,
             "message": (item.message or "")[:1024]}
            for item in events.items[:EVENT_LIMIT] if item.involved_object.uid == str(target.uid)
        ]
        logs = {}
        log_truncated = len(containers) < len(pod.spec.containers)
        for item in containers:
            response = api.read_namespaced_pod_log(
                target.name, target.namespace, container=item.name, limit_bytes=LOG_BYTES + 1,
                _preload_content=False, _request_timeout=TIMEOUT,
            )
            try:
                encoded = response.read(LOG_BYTES + 1)
            finally:
                response.close()
                response.release_conn()
            logs[item.name] = {"base64": base64.b64encode(encoded[:LOG_BYTES]).decode("ascii")}
            log_truncated |= len(encoded) > LOG_BYTES
    except Exception as exc:
        _raise_api_error(exc, "pod evidence collection failed")
    # Log endpoints address Pods by name. Discard reads if the Pod changed during collection.
    read_pod(bound)
    data = {"pod": spec, "events": event_data, "logs": logs}
    truncated = {
        "pod": len(containers) < len(pod.spec.containers),
        "events": bool(events.metadata._continue) or any(len(item.message or "") > 1024 for item in events.items),
        "logs": log_truncated,
    }
    descriptors = []
    for name, content in data.items():
        encoded = canonical_json(content)
        descriptors.append({
            "name": name, "source": "kubernetes_api", "status": "truncated" if truncated[name] else "collected",
            "size": len(encoded), "truncated": truncated[name], "sha256": hashlib.sha256(encoded).hexdigest(),
        })
    return bound, data, descriptors


def inspect_pod(target: PodTarget) -> dict[str, object]:
    """Read exact Pod metadata and image digests without fetching its logs."""
    pod = read_pod(target)
    bound = target.model_copy(update={"resource_version": pod.metadata.resource_version})
    containers = pod.spec.containers[:CONTAINER_LIMIT]
    image_ids = {item.name: item.image_id for item in pod.status.container_statuses or []}
    spec = {
        "target": bound.model_dump(mode="json"),
        "phase": pod.status.phase,
        "network_state": (pod.metadata.labels or {}).get(STATE_LABEL),
        "containers": [
            {"name": item.name, "image": item.image, "image_id": image_ids.get(item.name)}
            for item in containers
        ],
    }
    read_pod(bound)
    encoded = canonical_json(spec)
    truncated = len(containers) < len(pod.spec.containers)
    descriptor = {
        "name": "pod", "source": "kubernetes_api",
        "status": "truncated" if truncated else "collected",
        "size": len(encoded), "truncated": truncated, "sha256": hashlib.sha256(encoded).hexdigest(),
    }
    images = []
    for container in spec["containers"]:
        image_id = container["image_id"] or ""
        manifest_match = re.search(r"@(sha256:[0-9a-f]{64})$", image_id)
        runtime_id = re.fullmatch(r"(?:docker|containerd)://(sha256:[0-9a-f]{64})", image_id)
        bare_runtime_id = re.fullmatch(r"(sha256:[0-9a-f]{64})", image_id)
        digest = (manifest_match.group(1) if manifest_match else
                  runtime_id.group(1) if runtime_id else
                  bare_runtime_id.group(1) if bare_runtime_id else None)
        images.append({"container": container["name"], "digest": digest})
    return {
        "target": bound.model_dump(mode="json"),
        "network_state": spec["network_state"],
        "items": [descriptor],
        "images": images,
        "provenance": "kubernetes_api",
    }


def verify_isolation_target(target: PodTarget, sibling_pod_uid: str) -> dict[str, object]:
    """Recheck quarantine and require the selected sibling to be the sole payment endpoint."""
    if not sibling_pod_uid or sibling_pod_uid == str(target.uid):
        raise ValueError("isolation report does not identify a distinct sibling Pod")
    current = read_pod(target.model_copy(update={"resource_version": None}))
    labels = _require_live_quarantined_payment_pod(current)
    try:
        slices = discovery_api().list_namespaced_endpoint_slice(
            target.namespace,
            label_selector="kubernetes.io/service-name=paymentservice",
            limit=16,
            _request_timeout=TIMEOUT,
        )
    except Exception as exc:
        _raise_api_error(exc, "payment EndpointSlice lookup failed")
    if slices.metadata and slices.metadata._continue:
        raise ValueError("payment Service EndpointSlices exceed the verification limit")
    endpoints = [endpoint for item in slices.items for endpoint in item.endpoints or []]
    if any(
        not endpoint.target_ref or endpoint.target_ref.kind != "Pod" or not endpoint.target_ref.uid
        for endpoint in endpoints
    ):
        raise ValueError("payment Service EndpointSlice contains an unattributed endpoint")
    if any(endpoint.target_ref and endpoint.target_ref.uid == str(target.uid) for endpoint in endpoints):
        raise ValueError("payment Service still publishes the quarantined target")
    if {endpoint.target_ref.uid for endpoint in endpoints} != {sibling_pod_uid}:
        raise ValueError("payment Service endpoints do not contain only the verified sibling")
    sibling_endpoints = [
        endpoint for endpoint in endpoints
        if endpoint.target_ref.uid == sibling_pod_uid
    ]
    if (not sibling_endpoints or any(
            not endpoint.conditions or endpoint.conditions.ready is not True
            for endpoint in sibling_endpoints)):
        raise ValueError("healthy payment sibling is not a unique ready Service endpoint")
    sibling_refs = {endpoint.target_ref.name for endpoint in sibling_endpoints}
    if len(sibling_refs) != 1:
        raise ValueError("healthy payment sibling is not a unique ready Service endpoint")
    sibling_ref = sibling_endpoints[0].target_ref
    sibling = read_pod(PodTarget(
        cluster=target.cluster, namespace=target.namespace, name=sibling_ref.name, uid=sibling_pod_uid,
    ))
    sibling_labels = sibling.metadata.labels or {}
    containers = sibling.status.container_statuses or []
    if (sibling_labels.get("app") != "paymentservice"
            or sibling_labels.get(STATE_LABEL) != "active"
            or sibling.status.phase != "Running"
            or not containers or not all(container.ready for container in containers)):
        raise ValueError("payment sibling is not healthy and active")
    live_addresses = {
        address.ip for address in sibling.status.pod_ips or [] if address.ip
    }
    if sibling.status.pod_ip:
        live_addresses.add(sibling.status.pod_ip)
    endpoint_addresses = [
        address for endpoint in sibling_endpoints for address in endpoint.addresses or []
    ]
    if (not live_addresses or len(endpoint_addresses) != len(set(endpoint_addresses))
            or set(endpoint_addresses) != live_addresses):
        raise ValueError("payment Service EndpointSlice addresses do not match the live sibling Pod IPs")
    verified_target = read_pod(target.model_copy(update={"resource_version": current.metadata.resource_version}))
    _require_live_quarantined_payment_pod(verified_target)
    return {
        "target_uid": str(target.uid),
        "target_resource_version": current.metadata.resource_version,
        "target_network_state": labels[STATE_LABEL],
        "service_excludes_target": True,
        "sibling_uid": sibling_pod_uid,
        "sibling_active": True,
        "provenance": "kubernetes_api",
    }


if __name__ == "__main__":
    serve("k8s-mcp", 8000, inspect_pod, verify_isolation_target)
