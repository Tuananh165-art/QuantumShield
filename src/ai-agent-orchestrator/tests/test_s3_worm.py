import hashlib
from datetime import datetime, timedelta, timezone
from io import BytesIO

import pytest

from qshield.evidence import S3ObjectLockAdapter


class FakeS3:
    def __init__(self, default_retention_days=7):
        self.objects = {}
        self.retention = {}
        self.encryption = {}
        self.default_retention_days = default_retention_days
        self.put_request = None
        self.read_body = None

    def put_object(self, **kwargs):
        self.put_request = kwargs
        if kwargs.get("IfNoneMatch") == "*" and any(
            key[:2] == (kwargs["Bucket"], kwargs["Key"]) for key in self.objects
        ):
            raise ConditionalWriteConflict()
        version = "s3-version-1"
        key = (kwargs["Bucket"], kwargs["Key"], version)
        self.objects[key] = kwargs["Body"]
        if "ServerSideEncryption" in kwargs:
            self.encryption[key] = {
                "ServerSideEncryption": kwargs["ServerSideEncryption"],
                "SSEKMSKeyId": kwargs["SSEKMSKeyId"],
            }
        self.retention[key] = {
            "Mode": "COMPLIANCE",
            "RetainUntilDate": datetime.now(timezone.utc) + timedelta(days=self.default_retention_days),
        }
        result = {"VersionId": version}
        if "ServerSideEncryption" in kwargs:
            result.update(
                ServerSideEncryption=kwargs["ServerSideEncryption"],
                SSEKMSKeyId=kwargs["SSEKMSKeyId"],
            )
        return result

    def get_object(self, **kwargs):
        if "VersionId" in kwargs:
            version = kwargs["VersionId"]
        else:
            version = next(
                key[2] for key in reversed(list(self.objects))
                if key[:2] == (kwargs["Bucket"], kwargs["Key"])
            )
        self.read_body = BytesIO(self.objects[(kwargs["Bucket"], kwargs["Key"], version)])
        result = {"VersionId": version, "Body": self.read_body}
        result.update(self.encryption.get((kwargs["Bucket"], kwargs["Key"], version), {}))
        return result

    def get_object_retention(self, **kwargs):
        return self.retention[(kwargs["Bucket"], kwargs["Key"], kwargs["VersionId"])]

    def put_object_retention(self, **kwargs):
        self.retention[(kwargs["Bucket"], kwargs["Key"], kwargs["VersionId"])] = kwargs["Retention"]


class ConditionalWriteConflict(Exception):
    response = {"ResponseMetadata": {"HTTPStatusCode": 412}, "Error": {"Code": "PreconditionFailed"}}


def test_s3_adapter_writes_reads_and_verifies_exact_compliance_locked_version():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    retain_until = datetime.now(timezone.utc) + timedelta(days=2)
    archive = b"signed archive"
    key = store.key_for(hashlib.sha256(archive).hexdigest())

    version = store.put(archive, object_key=key, retain_until=retain_until.isoformat())

    assert version == "s3-version-1"
    assert client.put_request["Key"] == key
    assert "ObjectLockMode" not in client.put_request
    assert "ObjectLockRetainUntilDate" not in client.put_request
    assert client.put_request["ChecksumAlgorithm"] == "SHA256"
    assert client.put_request["IfNoneMatch"] == "*"
    assert client.put_request["ServerSideEncryption"] == "aws:kms"
    assert client.put_request["SSEKMSKeyId"] == "arn:aws:kms:region:account:key/id"
    assert store.read(key, version) == b"signed archive"
    assert store.verify_retention(
        key, version, retain_until=retain_until.isoformat(), now=datetime.now(timezone.utc).isoformat()
    )


def test_minio_adapter_uses_s3_object_lock_without_aws_kms_assumptions():
    client = FakeS3()
    store = S3ObjectLockAdapter(
        client, bucket="evidence-bucket", prefix="evidence/", kms_key_id=None,
        provenance="minio_object_lock",
    )
    retain_until = datetime.now(timezone.utc) + timedelta(days=2)
    archive = b"minio signed archive"
    key = store.key_for(hashlib.sha256(archive).hexdigest())

    version = store.put(archive, object_key=key, retain_until=retain_until.isoformat())

    assert version == "s3-version-1"
    assert store.provenance == "minio_object_lock"
    assert "ServerSideEncryption" not in client.put_request
    assert "SSEKMSKeyId" not in client.put_request
    assert ("evidence-bucket", key, version) not in client.encryption
    assert store.read(key, version) == archive
    assert store.verify_retention(
        key, version, retain_until=retain_until.isoformat(), now=datetime.now(timezone.utc).isoformat()
    )


def test_s3_adapter_preserves_bucket_default_retention_longer_than_requested():
    client = FakeS3(default_retention_days=30)
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    retain_until = datetime.now(timezone.utc) + timedelta(days=2)
    key = store.key_for(hashlib.sha256(b"archive").hexdigest())

    version = store.put(b"archive", object_key=key, retain_until=retain_until.isoformat())

    assert client.retention[("evidence-bucket", key, version)]["RetainUntilDate"] > retain_until
    assert store.verify_retention(
        key, version, retain_until=retain_until.isoformat(), now=datetime.now(timezone.utc).isoformat()
    )


def test_s3_adapter_rejects_out_of_prefix_keys_and_missing_version_ids():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")

    with pytest.raises(ValueError, match="prefix"):
        store.put(b"archive", object_key="other/archive", retain_until="2030-01-01T00:00:00Z")

    client.put_object = lambda **kwargs: {}
    with pytest.raises(ValueError, match="version"):
        store.put(
            b"archive", object_key=store.key_for(hashlib.sha256(b"archive").hexdigest()),
            retain_until="2030-01-01T00:00:00Z",
        )


def test_s3_adapter_rejects_mutable_null_versions():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    client.put_object = lambda **kwargs: {"VersionId": "null"}

    with pytest.raises(ValueError, match="immutable object version"):
        store.put(
            b"archive", object_key=store.key_for(hashlib.sha256(b"archive").hexdigest()),
            retain_until="2030-01-01T00:00:00Z",
        )
    with pytest.raises(ValueError, match="version"):
        store.read("evidence/archive", "null")
    assert not store.verify_retention(
        "evidence/archive", "null", retain_until="2030-01-01T00:00:00Z", now="2026-12-08T00:00:00Z"
    )


@pytest.mark.parametrize(
    "response",
    [
        {"VersionId": "s3-version-1", "ServerSideEncryption": "AES256"},
        {"VersionId": "s3-version-1", "ServerSideEncryption": "aws:kms", "SSEKMSKeyId": "arn:aws:kms:other"},
    ],
)
def test_s3_adapter_rejects_missing_or_wrong_kms_encryption_response(response):
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    client.put_object = lambda **kwargs: response

    with pytest.raises(ValueError, match="SSE-KMS key"):
        store.put(
            b"archive", object_key=store.key_for(hashlib.sha256(b"archive").hexdigest()),
            retain_until="2030-01-01T00:00:00Z",
        )


def test_s3_adapter_rejects_wrong_version_response_and_closes_body():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    key, version = "evidence/archive", "requested-version"
    body = BytesIO(b"archive")
    client.get_object = lambda **kwargs: {"VersionId": "different-version", "Body": body}

    with pytest.raises(ValueError, match="different evidence version"):
        store.read(key, version)

    assert body.closed


def test_s3_adapter_requires_compliance_mode_and_requested_retention():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    key = store.key_for(hashlib.sha256(b"archive").hexdigest())
    required = datetime.now(timezone.utc) + timedelta(days=2)
    version = store.put(b"archive", object_key=key, retain_until=required.isoformat())
    client.retention[("evidence-bucket", key, version)]["Mode"] = "GOVERNANCE"

    assert not store.verify_retention(
        key, version, retain_until=required.isoformat(), now=datetime.now(timezone.utc).isoformat()
    )
    client.retention[("evidence-bucket", key, version)] = {
        "Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(timezone.utc) + timedelta(days=1)
    }
    assert not store.verify_retention(
        key, version, retain_until=required.isoformat(), now=datetime.now(timezone.utc).isoformat()
    )


def test_s3_adapter_reuses_conditional_write_after_lost_success_response():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    archive = b"signed archive"
    key = store.key_for(hashlib.sha256(archive).hexdigest())
    original_put = client.put_object
    calls = 0

    def lost_first_response(**kwargs):
        nonlocal calls
        calls += 1
        result = original_put(**kwargs)
        if calls == 1:
            raise TimeoutError("response lost after S3 write")
        return result

    client.put_object = lost_first_response
    first_until = datetime.now(timezone.utc) + timedelta(days=1)
    with pytest.raises(TimeoutError):
        store.put(archive, object_key=key, retain_until=first_until.isoformat())

    retry_until = first_until + timedelta(minutes=1)
    version = store.put(archive, object_key=key, retain_until=retry_until.isoformat())

    assert version == "s3-version-1"
    assert len(client.objects) == 1
    assert client.retention[("evidence-bucket", key, version)]["RetainUntilDate"] >= retry_until


def test_s3_adapter_bounds_archives_before_upload():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")

    with pytest.raises(ValueError, match="size"):
        store.put(b"x" * (4 * 1024 * 1024 + 1), object_key="evidence/large", retain_until="2030-01-01T00:00:00Z")
    assert client.put_request is None


def test_s3_adapter_bounds_untrusted_stored_archives_on_read():
    client = FakeS3()
    store = S3ObjectLockAdapter(client, bucket="evidence-bucket", prefix="evidence/", kms_key_id="arn:aws:kms:region:account:key/id")
    key, version = "evidence/large", "s3-version-large"
    client.objects[("evidence-bucket", key, version)] = b"x" * (4 * 1024 * 1024 + 1)

    with pytest.raises(ValueError, match="size"):
        store.read(key, version)
