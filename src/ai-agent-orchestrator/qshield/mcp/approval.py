import hashlib
import hmac
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from qshield.contracts import ApprovalDecision, PodTarget
from qshield.evidence import canonical_json


class ReleaseDecision(ApprovalDecision):
    action: Literal["release_pod_isolation"]


def load_approval_key(path: Path) -> bytes:
    try:
        key = path.read_bytes()
    except OSError as exc:
        raise RuntimeError("approval HMAC key is unavailable") from exc
    if len(key) < 32:
        raise RuntimeError("approval HMAC key must contain at least 32 bytes")
    return key


def sign_approval(key: bytes, target: PodTarget | dict, approval: ApprovalDecision | dict, evidence_sha256: str) -> str:
    if len(key) < 32:
        raise ValueError("approval HMAC key is missing or too short")
    target = PodTarget.model_validate(target)
    if isinstance(approval, dict):
        model = ReleaseDecision if approval.get("action") == "release_pod_isolation" else ApprovalDecision
        approval = model.model_validate(approval)
    approval = type(approval).model_validate(approval.model_dump())
    expires = datetime.fromisoformat(approval.expires_at.replace("Z", "+00:00"))
    if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
        raise ValueError("approval expired or missing timezone")
    if (approval.decision != "approve" or approval.pod_uid != target.uid
            or not target.resource_version or approval.resource_version != target.resource_version
            or approval.evidence_sha256 != evidence_sha256):
        raise ValueError("approval binding mismatch")
    payload = {"target": target.model_dump(mode="json"), "approval": approval.model_dump(mode="json"),
               "evidence_sha256": evidence_sha256}
    return hmac.new(key, canonical_json(payload), hashlib.sha256).hexdigest()
