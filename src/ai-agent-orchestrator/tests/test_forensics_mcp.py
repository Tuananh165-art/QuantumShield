import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from qshield.contracts import PodTarget
from qshield.evidence import InMemoryWormAdapter, S3ObjectLockAdapter
from qshield.mcp import forensics_server as forensics


def test_active_evidence_signer_must_be_in_trusted_ring(monkeypatch):
    active = SimpleNamespace(key_id="active", public_key_bytes=b"active public key")
    other_key = b"different public key"
    other_kid = hashlib.sha256(other_key).hexdigest()[:24]
    ring = json.dumps({
        "algorithm": "ML-DSA-65",
        "keys": {other_kid: base64.b64encode(other_key).decode("ascii")},
    }).encode()
    monkeypatch.setattr(forensics, "signer", lambda: active)
    monkeypatch.setattr(forensics, "PUBLIC_KEYS_FILE", Mock(read_bytes=Mock(return_value=ring)))

    with pytest.raises(ValueError, match="active evidence signing key is not pinned"):
        forensics.trusted_public_keys()


def test_capture_stops_before_snapshot_when_active_key_was_revoked(monkeypatch):
    active = SimpleNamespace(key_id="active", public_key_bytes=b"active public key")
    other_key = b"different public key"
    other_kid = hashlib.sha256(other_key).hexdigest()[:24]
    ring = json.dumps({
        "algorithm": "ML-DSA-65",
        "keys": {other_kid: base64.b64encode(other_key).decode("ascii")},
    }).encode()
    snapshot = Mock()
    monkeypatch.setattr(forensics, "signer", lambda: active)
    monkeypatch.setattr(forensics, "PUBLIC_KEYS_FILE", Mock(read_bytes=Mock(return_value=ring)))
    monkeypatch.setattr(forensics, "snapshot", snapshot)

    with pytest.raises(ValueError, match="active evidence signing key is not pinned"):
        forensics.capture_and_sign_pod_forensics(
            PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4()),
        )
    snapshot.assert_not_called()


@pytest.mark.parametrize("region", ["ap-southeast-1", "us-east-1"])
def test_s3_mode_uses_regional_private_endpoint_with_ambient_irsa_credentials(monkeypatch, region):
    monkeypatch.setenv("QS_WORM_MODE", "s3")
    monkeypatch.setenv("QS_EVIDENCE_RETENTION_DAYS", "7")
    monkeypatch.setenv("QS_S3_BUCKET", "evidence-bucket")
    monkeypatch.setenv("QS_S3_PREFIX", "evidence/")
    monkeypatch.setenv("QS_S3_KMS_KEY_ARN", "arn:aws:kms:region:account:key/id")
    monkeypatch.setenv("AWS_REGION", region)
    client = object()
    client_factory = Mock(return_value=client)
    s3_config = object()
    config_factory = Mock(return_value=s3_config)
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(client=client_factory))
    config_module = ModuleType("botocore.config")
    config_module.Config = config_factory
    botocore_module = ModuleType("botocore")
    botocore_module.__path__ = []
    botocore_module.config = config_module
    monkeypatch.setitem(sys.modules, "botocore", botocore_module)
    monkeypatch.setitem(sys.modules, "botocore.config", config_module)

    store = forensics.configured_store()

    assert isinstance(store, S3ObjectLockAdapter)
    assert store._bucket == "evidence-bucket"
    assert store._kms_key_id == "arn:aws:kms:region:account:key/id"
    config_factory.assert_called_once_with(s3={"us_east_1_regional_endpoint": "regional"})
    client_factory.assert_called_once_with("s3", region_name=region, config=s3_config)
    monkeypatch.delenv("QS_S3_KMS_KEY_ARN")
    with pytest.raises(KeyError, match="QS_S3_KMS_KEY_ARN"):
        forensics.configured_store()


def test_minio_mode_requires_private_https_endpoint_and_explicit_credentials(monkeypatch, tmp_path):
    monkeypatch.setenv("QS_WORM_MODE", "minio")
    monkeypatch.setenv("QS_MINIO_ENDPOINT_URL", "https://minio.security-ops.svc:9000")
    monkeypatch.setenv("QS_MINIO_BUCKET", "quantumshield-forensics-worm")
    monkeypatch.setenv("QS_MINIO_ACCESS_KEY", "qshield-writer")
    monkeypatch.setenv("QS_MINIO_SECRET_KEY", "a" * 32)
    ca_bundle = tmp_path / "ca.crt"
    ca_bundle.write_text("test CA", encoding="utf-8")
    monkeypatch.setenv("QS_MINIO_CA_BUNDLE", str(ca_bundle))
    monkeypatch.setenv("QS_S3_PREFIX", "evidence/")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "must-not-be-used")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-be-used")
    client = object()
    client_factory = Mock(return_value=client)
    config_factory = Mock(return_value=object())
    config_module = ModuleType("botocore.config")
    config_module.Config = config_factory
    botocore_module = ModuleType("botocore")
    botocore_module.__path__ = []
    botocore_module.config = config_module
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(client=client_factory))
    monkeypatch.setitem(sys.modules, "botocore", botocore_module)
    monkeypatch.setitem(sys.modules, "botocore.config", config_module)

    store = forensics.configured_store()

    assert isinstance(store, S3ObjectLockAdapter)
    assert store.provenance == "minio_object_lock"
    assert store._bucket == "quantumshield-forensics-worm"
    assert store._kms_key_id is None
    assert client_factory.call_args.args == ("s3",)
    assert client_factory.call_args.kwargs["endpoint_url"] == "https://minio.security-ops.svc:9000"
    assert client_factory.call_args.kwargs["aws_access_key_id"] == "qshield-writer"
    assert client_factory.call_args.kwargs["aws_secret_access_key"] == "a" * 32
    assert client_factory.call_args.kwargs["verify"] == str(ca_bundle)
    assert config_factory.call_args.kwargs == {
        "signature_version": "s3v4", "s3": {"addressing_style": "path"},
    }


@pytest.mark.parametrize("endpoint", [
    "http://minio.security-ops.svc:9000",
    "https://127.0.0.1:9000",
    "https://minio.example.com",
    "https://user:pass@minio.security-ops.svc:9000",
])
def test_minio_mode_rejects_non_private_or_untrusted_endpoint(monkeypatch, endpoint):
    monkeypatch.setenv("QS_WORM_MODE", "minio")
    monkeypatch.setenv("QS_MINIO_ENDPOINT_URL", endpoint)
    with pytest.raises(ValueError, match="private HTTPS service endpoint"):
        forensics.configured_store()


@pytest.mark.parametrize("name", [
    "QS_MINIO_BUCKET", "QS_MINIO_ACCESS_KEY", "QS_MINIO_SECRET_KEY", "QS_MINIO_CA_BUNDLE",
])
def test_minio_mode_requires_explicit_credentials_and_trust_bundle(monkeypatch, name):
    monkeypatch.setenv("QS_WORM_MODE", "minio")
    monkeypatch.setenv("QS_MINIO_ENDPOINT_URL", "https://minio.security-ops.svc:9000")
    monkeypatch.setenv("QS_MINIO_BUCKET", "quantumshield-forensics-worm")
    monkeypatch.setenv("QS_MINIO_ACCESS_KEY", "qshield-writer")
    monkeypatch.setenv("QS_MINIO_SECRET_KEY", "a" * 32)
    monkeypatch.setenv("QS_MINIO_CA_BUNDLE", "/var/run/qshield/minio-ca/ca.crt")
    monkeypatch.delenv(name)
    with pytest.raises(ValueError, match=name):
        forensics.configured_store()


def test_minio_mode_fails_startup_when_ca_bundle_is_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("QS_WORM_MODE", "minio")
    monkeypatch.setenv("QS_MINIO_ENDPOINT_URL", "https://minio.security-ops.svc:9000")
    monkeypatch.setenv("QS_MINIO_BUCKET", "quantumshield-forensics-worm")
    monkeypatch.setenv("QS_MINIO_ACCESS_KEY", "qshield-writer")
    monkeypatch.setenv("QS_MINIO_SECRET_KEY", "a" * 32)
    monkeypatch.setenv("QS_MINIO_CA_BUNDLE", str(tmp_path / "missing-ca.crt"))

    with pytest.raises(ValueError, match="existing CA bundle"):
        forensics.configured_store()


def test_minio_mode_uses_configured_retention_days(monkeypatch):
    monkeypatch.setenv("QS_EVIDENCE_RETENTION_DAYS", "7")

    assert forensics.configured_retention_days("minio") == 7


def test_unknown_worm_mode_never_falls_back_to_memory(monkeypatch):
    monkeypatch.setenv("QS_WORM_MODE", "remote-but-unconfigured")

    with pytest.raises(ValueError, match="QS_WORM_MODE"):
        forensics.configured_store()


def test_missing_worm_mode_fails_closed(monkeypatch):
    monkeypatch.delenv("QS_WORM_MODE", raising=False)

    with pytest.raises(ValueError, match="explicitly set"):
        forensics.configured_store()


def test_memory_mode_is_explicit_local_mock(monkeypatch):
    monkeypatch.setenv("QS_WORM_MODE", "memory")

    assert isinstance(forensics.configured_store(), InMemoryWormAdapter)
    assert forensics.configured_retention_days("memory") == 1


@pytest.mark.parametrize("value", [None, "0", "36501", "1.5", "seven"])
def test_s3_mode_requires_bounded_integer_retention(monkeypatch, value):
    monkeypatch.setenv("QS_WORM_MODE", "s3")
    if value is None:
        monkeypatch.delenv("QS_EVIDENCE_RETENTION_DAYS", raising=False)
    else:
        monkeypatch.setenv("QS_EVIDENCE_RETENTION_DAYS", value)

    with pytest.raises(ValueError, match="QS_EVIDENCE_RETENTION_DAYS"):
        forensics.configured_retention_days("s3")


def test_s3_mode_uses_configured_retention_days(monkeypatch):
    monkeypatch.setenv("QS_WORM_MODE", "s3")
    monkeypatch.setenv("QS_EVIDENCE_RETENTION_DAYS", "37")

    assert forensics.configured_retention_days("s3") == 37


def test_capture_signs_receipt_with_configured_retention_horizon(monkeypatch):
    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4())
    monkeypatch.setattr(forensics, "signer", lambda: SimpleNamespace(key_id="test-key", public_key_bytes=b"test-pub"))
    monkeypatch.setattr(forensics, "trusted_public_keys", lambda: {"test-key": b"test-pub"})
    monkeypatch.setattr(forensics, "snapshot", lambda _: (target, {}, []))
    capture = Mock(return_value=object())
    monkeypatch.setattr(forensics, "capture_and_sign", capture)
    monkeypatch.setattr(forensics, "asdict", lambda _: {})
    monkeypatch.setattr(forensics, "EVIDENCE_RETENTION_DAYS", 37)

    forensics.capture_and_sign_pod_forensics(target)

    kwargs = capture.call_args.kwargs
    assert datetime.fromisoformat(kwargs["retain_until"]) - datetime.fromisoformat(kwargs["now"]) == timedelta(days=37)


def test_missing_signing_key_stops_before_kubernetes(monkeypatch):
    monkeypatch.setattr(forensics, "SEED_FILE", Mock(read_bytes=Mock(side_effect=FileNotFoundError)))
    snapshot = Mock()
    monkeypatch.setattr(forensics, "snapshot", snapshot)
    with pytest.raises(FileNotFoundError):
        forensics.capture_and_sign_pod_forensics(PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4()))
    snapshot.assert_not_called()


def test_signer_keeps_one_key_for_process_lifetime(monkeypatch):
    seed = os.urandom(32)
    read_seed = Mock(return_value=seed)
    monkeypatch.setattr(forensics, "SEED_FILE", Mock(read_bytes=read_seed))
    forensics.signer.cache_clear()
    try:
        first = forensics.signer()
        assert forensics.signer() is first
        read_seed.assert_called_once_with()
    finally:
        forensics.signer.cache_clear()


@pytest.mark.parametrize("status,code,retryable", [
    (503, "ServiceUnavailable", True), (429, "Throttling", True),
    (409, "ConditionalRequestConflict", True), (403, "AccessDenied", False),
])
def test_s3_capture_failure_preserves_only_transient_storage_errors(monkeypatch, status, code, retryable):
    from types import SimpleNamespace

    from qshield.mcp.transport import RetryableMcpError

    class AwsFailure(Exception):
        def __init__(self, status):
            self.response = {
                "ResponseMetadata": {"HTTPStatusCode": status},
                "Error": {"Code": code},
            }

    target = PodTarget(
        cluster="local", namespace="boutique", name="front", uid=uuid4(), resource_version="7",
    )
    monkeypatch.setattr(forensics, "signer", lambda: SimpleNamespace(key_id="test-key", public_key_bytes=b"test-pub"))
    monkeypatch.setattr(forensics, "trusted_public_keys", lambda: {"test-key": b"test-pub"})
    monkeypatch.setattr(forensics, "snapshot", lambda _: (target, {"pod": {}}, []))
    monkeypatch.setattr(forensics, "capture_and_sign", Mock(side_effect=AwsFailure(status)))

    expected = RetryableMcpError if retryable else AwsFailure
    with pytest.raises(expected):
        forensics.capture_and_sign_pod_forensics(target)


def test_s3_read_timeout_during_receipt_verification_is_retryable(monkeypatch):
    from types import SimpleNamespace

    from qshield.mcp.transport import RetryableMcpError

    class ReadTimeoutError(Exception):
        __module__ = "botocore.exceptions"

    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4())
    manifest = {
        "target": target.model_dump(mode="json"), "object_key": "evidence/" + "a" * 64,
        "storage_version_id": "version-1", "archive_sha256": "a" * 64,
    }
    receipt = {
        "manifest": manifest, "version_id": "version-1", "object_key": manifest["object_key"],
        "archive_sha256": "a" * 64, "signature": {},
    }

    class Store:
        def read(self, *_):
            raise ReadTimeoutError("private endpoint timed out")

    monkeypatch.setattr(forensics, "signer", lambda: SimpleNamespace(public_key_bytes=b"key"))
    monkeypatch.setattr(forensics, "trusted_public_keys", lambda: {})
    monkeypatch.setattr(forensics, "store", Store())
    monkeypatch.setattr(forensics, "verify_evidence_with_keyring", lambda *_: True)

    with pytest.raises(RetryableMcpError, match="verification transport failure"):
        forensics.verify_forensic_evidence(receipt)


def test_signed_receipt_excludes_raw_bytes_and_verifies_retained_version(monkeypatch):
    from qshield.evidence import EvidenceSigner

    signing_key = EvidenceSigner.from_seed(os.urandom(32))
    key_id = signing_key.key_id
    keyring = json.dumps({
        "algorithm": "ML-DSA-65",
        "keys": {key_id: base64.b64encode(signing_key.public_key_bytes).decode("ascii")},
    }).encode()
    monkeypatch.setattr(forensics, "signer", lambda: signing_key)
    monkeypatch.setattr(forensics, "PUBLIC_KEYS_FILE", Mock(read_bytes=Mock(return_value=keyring)))
    store = InMemoryWormAdapter()
    monkeypatch.setattr(forensics, "store", store)
    target = PodTarget(cluster="local", namespace="boutique", name="front", uid=uuid4(), resource_version="42")
    items = [{"name": "logs", "size": 9, "status": "collected", "source": "kubernetes_api",
              "truncated": False, "sha256": hashlib.sha256(b"sensitive").hexdigest()}]
    monkeypatch.setattr(forensics, "snapshot", lambda _: (target, {"logs": "sensitive"}, items))
    receipt = forensics.capture_and_sign_pod_forensics(target)
    assert receipt["status"] == "EVIDENCE_VERIFIED" and receipt["provenance"] == "local_mock"
    assert receipt["manifest"]["items"] == items and "sensitive" not in json.dumps(receipt)
    assert forensics.verify_forensic_evidence(receipt)["target"] == target.model_dump(mode="json")
    bad_signature = {**receipt, "signature": {**receipt["signature"], "signature_base64": "%%%"}}
    read = Mock(return_value=b"")
    with monkeypatch.context() as context:
        context.setattr(store, "read", read)
        with pytest.raises(ValueError, match="verification failed"):
            forensics.verify_forensic_evidence(bad_signature)
        read.assert_not_called()
    assert receipt["signature"]["algorithm"] == "ML-DSA-65"
    duplicate = forensics.capture_and_sign_pod_forensics(target)
    assert duplicate["archive_sha256"] == receipt["archive_sha256"]
    with pytest.raises(ValueError, match="verification failed"):
        forensics.verify_forensic_evidence({**receipt, "version_id": "different-version"})
    with pytest.raises(ValueError, match="verification failed"):
        forensics.verify_forensic_evidence({**receipt, "archive_sha256": "0" * 64})
    receipt["manifest"]["target"]["uid"] = str(uuid4())
    with pytest.raises(ValueError, match="verification failed"):
        forensics.verify_forensic_evidence(receipt)
