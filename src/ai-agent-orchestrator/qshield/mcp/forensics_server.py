import gzip
import hashlib
import os
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from qshield.contracts import PodTarget
from qshield.evidence import (
    EvidenceSigner,
    InMemoryWormAdapter,
    S3ObjectLockAdapter,
    WormStore,
    canonical_json,
    capture_and_sign,
    load_evidence_public_keyring,
    verify_evidence_with_keyring,
)

from .k8s_server import snapshot
from .transport import RetryableMcpError, load_mcp_token, require_credential_distinct_from_key, serve

SEED_FILE = Path("/var/run/qshield/evidence-seed")
PUBLIC_KEYS_FILE = Path("/var/run/qshield/evidence-public-keys.json")
_RETRYABLE_AWS_CODES = {
    "RequestTimeout", "RequestTimeoutException", "Throttling", "ThrottlingException",
    "SlowDown", "ServiceUnavailable", "ConditionalRequestConflict",
}
_RETRYABLE_AWS_ERRORS = {
    "EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError",
    "ConnectionClosedError", "IncompleteReadError",
}


def _retryable_storage_failure(error: Exception) -> bool:
    response = getattr(error, "response", {})
    metadata = response.get("ResponseMetadata", {}) if isinstance(response, dict) else {}
    details = response.get("Error", {}) if isinstance(response, dict) else {}
    status = metadata.get("HTTPStatusCode") if isinstance(metadata, dict) else None
    code = details.get("Code") if isinstance(details, dict) else None
    error_name = type(error).__name__
    return (
        status == 408 or status == 429 or isinstance(status, int) and status >= 500
        or isinstance(code, str) and code in _RETRYABLE_AWS_CODES
        or type(error).__module__.startswith("botocore") and error_name in _RETRYABLE_AWS_ERRORS
    )


def configured_store() -> WormStore:
    mode = os.getenv("QS_WORM_MODE")
    if mode is None:
        raise ValueError("QS_WORM_MODE must be explicitly set to memory, s3 or minio")
    if mode == "memory":
        return InMemoryWormAdapter()
    if mode == "minio":
        endpoint = os.getenv("QS_MINIO_ENDPOINT_URL", "")
        parsed = None
        try:
            parsed = urlsplit(endpoint)
            hostname = (parsed.hostname or "").lower()
            port = parsed.port
        except ValueError:
            hostname, port = "", None
        if (parsed is None or parsed.scheme != "https" or not hostname.endswith((".svc", ".svc.cluster.local"))
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in ("", "/") or port is not None and not 1 <= port <= 65535):
            raise ValueError("QS_MINIO_ENDPOINT_URL must be a private HTTPS service endpoint")
        try:
            bucket = os.environ["QS_MINIO_BUCKET"]
            access_key = os.environ["QS_MINIO_ACCESS_KEY"]
            secret_key = os.environ["QS_MINIO_SECRET_KEY"]
            ca_bundle = os.environ["QS_MINIO_CA_BUNDLE"]
        except KeyError as exc:
            raise ValueError(f"{exc.args[0]} is required for MinIO Object Lock") from None
        if (not bucket or not access_key or len(secret_key) < 32 or not Path(ca_bundle).is_absolute()
                or not Path(ca_bundle).is_file()):
            raise ValueError("MinIO bucket, access key, 32-character secret key and existing CA bundle are required")
        import boto3
        from botocore.config import Config

        return S3ObjectLockAdapter(
            boto3.client(
                "s3",
                endpoint_url=endpoint,
                region_name=os.getenv("QS_MINIO_REGION", "us-east-1"),
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
                verify=ca_bundle,
            ),
            bucket=bucket,
            prefix=os.getenv("QS_MINIO_PREFIX", "evidence/"),
            kms_key_id=None,
            provenance="minio_object_lock",
        )
    if mode != "s3":
        raise ValueError("QS_WORM_MODE must be memory, s3 or minio")
    bucket = os.environ["QS_S3_BUCKET"]
    prefix = os.getenv("QS_S3_PREFIX", "evidence/")
    kms_key_id = os.environ["QS_S3_KMS_KEY_ARN"]
    import boto3
    from botocore.config import Config

    return S3ObjectLockAdapter(
        boto3.client(
            "s3",
            region_name=os.environ["AWS_REGION"],
            config=Config(s3={"us_east_1_regional_endpoint": "regional"}),
        ),
        bucket=bucket,
        prefix=prefix,
        kms_key_id=kms_key_id,
    )


def configured_retention_days(mode: str | None = None) -> int:
    mode = mode or os.getenv("QS_WORM_MODE")
    if mode == "memory":
        return 1
    raw = os.getenv("QS_EVIDENCE_RETENTION_DAYS", "")
    if mode not in {"s3", "minio"} or not raw or not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= 36500:
        raise ValueError("QS_EVIDENCE_RETENTION_DAYS must be an integer from 1 to 36500 in s3 or minio mode")
    return int(raw)


store = configured_store()
EVIDENCE_RETENTION_DAYS = configured_retention_days()


@lru_cache(maxsize=1)
def signer() -> EvidenceSigner:
    return EvidenceSigner.from_seed(SEED_FILE.read_bytes())


def trusted_public_keys() -> dict[str, bytes]:
    keys = load_evidence_public_keyring(PUBLIC_KEYS_FILE.read_bytes())
    active = signer()
    if keys.get(active.key_id) != active.public_key_bytes:
        raise ValueError("active evidence signing key is not pinned")
    return keys


def capture_and_sign_pod_forensics(target: PodTarget) -> dict[str, object]:
    """Sign and verify a bounded Pod snapshot in the configured evidence store."""
    key = signer()
    trusted_public_keys()
    bound, data, descriptors = snapshot(target)
    archive = gzip.compress(canonical_json(data), mtime=0)
    now = datetime.now(timezone.utc)
    try:
        receipt = capture_and_sign(
            target=bound.model_dump(mode="json"), archive=archive, signer=key, store=store,
            retain_until=(now + timedelta(days=EVIDENCE_RETENTION_DAYS)).isoformat(), now=now.isoformat(), items=descriptors,
        )
    except Exception as exc:
        if _retryable_storage_failure(exc):
            raise RetryableMcpError("evidence storage transport failure") from None
        raise
    return {"status": "EVIDENCE_VERIFIED", **asdict(receipt)}


def verify_forensic_evidence(receipt: dict) -> dict[str, object]:
    """Recheck the exact signed archive version and its configured retention."""
    try:
        manifest = receipt["manifest"]
        version = receipt["version_id"]
        object_key = receipt["object_key"]
        verify_evidence_with_keyring(manifest, receipt["signature"], trusted_public_keys())
        if manifest["object_key"] != object_key or manifest["storage_version_id"] != version:
            raise ValueError("evidence object reference does not match signed manifest")
        digest = hashlib.sha256(store.read(object_key, version)).hexdigest()
        valid = (
            digest == manifest["archive_sha256"] == receipt["archive_sha256"]
            and store.verify_retention(
                object_key,
                version,
                retain_until=manifest["retention_until"],
                now=datetime.now(timezone.utc).isoformat(),
            )
        )
    except (KeyError, ValueError, TypeError):
        valid = False
    except Exception as exc:
        if _retryable_storage_failure(exc):
            raise RetryableMcpError("evidence storage verification transport failure") from None
        valid = False
    if not valid:
        raise ValueError("evidence verification failed")
    return {"status": "EVIDENCE_VERIFIED", "version_id": version, "archive_sha256": digest,
            "target": PodTarget.model_validate(manifest["target"]).model_dump(mode="json"),
            "provenance": store.provenance}


if __name__ == "__main__":
    seed = SEED_FILE.read_bytes()
    require_credential_distinct_from_key(load_mcp_token(), seed, "MCP bearer token")
    signer()
    trusted_public_keys()
    serve("forensics-mcp", 8001, capture_and_sign_pod_forensics, verify_forensic_evidence)
