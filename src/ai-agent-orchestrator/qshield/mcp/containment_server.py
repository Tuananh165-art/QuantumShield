import hmac
from pathlib import Path
from threading import Lock

from qshield.contracts import ApprovalDecision, PodTarget

from .approval import ReleaseDecision, load_approval_key, sign_approval
from .k8s_server import STATE_LABEL, TIMEOUT, StalePod, _raise_api_error, check_identity, core_api, read_pod
from .transport import RetryableMcpError, load_mcp_token, require_credential_distinct_from_key, serve

KEY_FILE = Path("/var/run/qshield/approval-hmac")
LABEL_PATH = "/metadata/labels/quantumshield.io~1network-state"
_lock = Lock()


def _change_state(target, approval, evidence_sha256, approval_hmac, before, after) -> dict[str, object]:
    expected = sign_approval(load_approval_key(KEY_FILE), target, approval, evidence_sha256)
    if not hmac.compare_digest(expected.encode("utf-8"), approval_hmac.encode("utf-8")):
        raise ValueError("invalid approval HMAC")
    with _lock:
        result = {
            "status": "APPLIED_UNVERIFIED" if after == "quarantined" else "RELEASED_UNVERIFIED",
            "target": target.model_dump(mode="json"),
            "network_state": after,
        }
        try:
            pod = read_pod(target.model_copy(update={"resource_version": None}))
            labels = pod.metadata.labels or {}
            if labels.get("app") != "paymentservice":
                raise ValueError("containment target is not a paymentservice Pod")
            current = labels.get(STATE_LABEL)
            if current == after:
                return result
            check_identity(target, pod)
        except StalePod as exc:
            return {"status": str(exc), "target": target.model_dump(mode="json")}
        if current != before:
            raise ValueError("pod network state precondition failed")
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": str(target.uid)},
            {"op": "test", "path": "/metadata/resourceVersion", "value": target.resource_version},
            {"op": "test", "path": LABEL_PATH, "value": before},
            {"op": "replace", "path": LABEL_PATH, "value": after},
        ]
        # Recheck expiry immediately before the only write, after any lock wait and Pod GET.
        if not hmac.compare_digest(sign_approval(load_approval_key(KEY_FILE), target, approval, evidence_sha256), expected):
            raise ValueError("approval key changed")
        try:
            updated = core_api().patch_namespaced_pod(
                target.name, target.namespace, patch,
                _content_type="application/json-patch+json", _request_timeout=TIMEOUT,
            )
        except Exception as exc:
            if getattr(exc, "status", None) in {409, 422}:
                try:
                    read_pod(target)
                except StalePod as stale:
                    return {"status": str(stale), "target": target.model_dump(mode="json")}
            try:
                _raise_api_error(exc, "pod JSON Patch failed")
            except RetryableMcpError:
                return {
                    "status": "APPLY_OUTCOME_UNKNOWN",
                    "target": target.model_dump(mode="json"),
                    "network_state": "unknown",
                }
        check_identity(target.model_copy(update={"resource_version": None}), updated)
        if (updated.metadata.labels or {}).get(STATE_LABEL) != after:
            raise RuntimeError("unexpected pod patch response")
        return result


def isolate_pod_network(target: PodTarget, approval: ApprovalDecision, evidence_sha256: str, approval_hmac: str) -> dict[str, object]:
    """Apply an operator-approved quarantine to one exact Pod version."""
    if approval.action != "isolate_pod_network":
        raise ValueError("wrong approval action")
    return _change_state(target, approval, evidence_sha256, approval_hmac, "active", "quarantined")


def release_pod_isolation(target: PodTarget, approval: ReleaseDecision, evidence_sha256: str, approval_hmac: str) -> dict[str, object]:
    """Release an exact quarantined Pod version using a separately signed release approval."""
    if approval.action != "release_pod_isolation":
        raise ValueError("wrong approval action")
    return _change_state(target, approval, evidence_sha256, approval_hmac, "quarantined", "active")


if __name__ == "__main__":
    key = load_approval_key(KEY_FILE)
    require_credential_distinct_from_key(load_mcp_token(), key, "MCP bearer token")
    serve("containment-mcp", 8003, isolate_pod_network, release_pod_isolation)
