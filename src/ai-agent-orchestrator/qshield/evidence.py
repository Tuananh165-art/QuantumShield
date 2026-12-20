from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import uuid4

from .contracts import PodTarget

MAX_ARCHIVE_BYTES = 4 * 1024 * 1024
MAX_SIGNATURE_BASE64_CHARS = 16_384
MLDSA65_SIGNATURE_BYTES = 3_309
MLDSA65_SIGNATURE_BASE64_CHARS = 4_412


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def normalize_items(items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if items is None:
        return []
    if not isinstance(items, list) or len(items) > 64:
        raise ValueError("evidence item list exceeds the allowed bound")
    normalized = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("evidence item must be an object")
        name = item.get("name")
        source = item.get("source")
        size = item.get("size")
        truncated = item.get("truncated")
        status = item.get("status")
        if not isinstance(name, str) or not name or len(name) > 64:
            raise ValueError("evidence item name is invalid")
        if not isinstance(source, str) or source not in {"kubernetes_api", "falco_webhook", "local_fixture"}:
            raise ValueError("evidence item source is invalid")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0 or size > 16_777_216:
            raise ValueError("evidence item size is invalid")
        if (not isinstance(truncated, bool) or not isinstance(status, str)
                or status not in {"collected", "truncated", "unavailable"}):
            raise ValueError("evidence item status is invalid")
        item_status = {"name": name, "source": source, "size": size, "truncated": truncated, "status": status}
        digest = item.get("sha256")
        if digest is not None:
            if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("evidence item SHA-256 is invalid")
            item_status["sha256"] = digest
        normalized.append(item_status)
    return normalized


def is_verified_receipt_for_target(value: Any, target: dict[str, Any]) -> bool:
    """Validate signed-receipt shape and bindings; the forensics MCP verifies the ML-DSA signature."""
    if not isinstance(value, dict) or value.get("status") != "EVIDENCE_VERIFIED":
        return False
    if value.keys() - {"status", "version_id", "archive_sha256", "object_key", "manifest", "signature", "provenance"}:
        return False
    digest = value.get("archive_sha256")
    if (
        not isinstance(digest, str) or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
        or not isinstance(value.get("version_id"), str) or not value["version_id"]
        or not isinstance(value.get("object_key"), str) or not value["object_key"]
        or not isinstance(value.get("provenance"), str)
        or value["provenance"] not in {"local_mock", "aws_s3_object_lock", "minio_object_lock"}
    ):
        return False
    manifest = value.get("manifest")
    if not isinstance(manifest, dict) or set(manifest) != {
        "schema_version", "captured_at", "target", "archive_sha256", "archive_size",
        "retention_until", "object_key", "storage_version_id", "signer_key_id", "items",
    }:
        return False
    manifest_target = manifest.get("target")
    if not isinstance(manifest_target, dict) or manifest_target.keys() - {
        "cluster", "namespace", "name", "uid", "resource_version",
    }:
        return False
    signature = value.get("signature")
    if not isinstance(signature, dict) or set(signature) != {
        "algorithm", "key_id", "manifest_sha256", "signature_base64",
    }:
        return False
    signature_base64 = signature["signature_base64"]
    manifest_digest = signature["manifest_sha256"]
    if (
        manifest["schema_version"] != "1"
        or not isinstance(manifest["captured_at"], str) or not manifest["captured_at"]
        or not isinstance(manifest["retention_until"], str) or not manifest["retention_until"]
        or not isinstance(manifest["archive_size"], int) or isinstance(manifest["archive_size"], bool)
        or not 0 <= manifest["archive_size"] <= MAX_ARCHIVE_BYTES
        or manifest["archive_sha256"] != digest
        or manifest["object_key"] != value["object_key"]
        or manifest["storage_version_id"] != value["version_id"]
        or not isinstance(manifest["signer_key_id"], str) or not manifest["signer_key_id"]
        or signature["algorithm"] != "ML-DSA-65"
        or signature["key_id"] != manifest["signer_key_id"]
        or not isinstance(manifest_digest, str) or len(manifest_digest) != 64
        or any(char not in "0123456789abcdef" for char in manifest_digest)
        or not isinstance(signature_base64, str)
        or len(signature_base64) != MLDSA65_SIGNATURE_BASE64_CHARS
    ):
        return False
    try:
        if normalize_items(manifest["items"]) != manifest["items"]:
            return False
        if hashlib.sha256(canonical_json(manifest)).hexdigest() != manifest_digest:
            return False
        signature_bytes = base64.b64decode(signature_base64, validate=True)
        if (
            len(signature_bytes) != MLDSA65_SIGNATURE_BYTES
            or base64.b64encode(signature_bytes).decode("ascii") != signature_base64
        ):
            return False
        observed = PodTarget.model_validate(manifest_target).model_dump(mode="json")
        expected = PodTarget.model_validate(target).model_dump(mode="json")
    except (TypeError, ValueError):
        return False
    return all(
        observed.get(key) == expected.get(key)
        for key in ("cluster", "namespace", "name", "uid")
    ) and bool(observed.get("resource_version")) and (
        expected.get("resource_version") is None
        or observed.get("resource_version") == expected.get("resource_version")
    )


class EvidenceSigner:
    """FIPS 204 ML-DSA-65 signer. It deliberately has no fake-key fallback."""

    def __init__(self, private_key: Any):
        self._private_key = private_key
        self._public_bytes = private_key.public_key().public_bytes_raw()
        self.key_id = hashlib.sha256(self._public_bytes).hexdigest()[:24]

    @classmethod
    def generate(cls) -> EvidenceSigner:
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as exc:
            raise RuntimeError("cryptography ML-DSA support is required; signing is disabled") from exc
        return cls(mldsa.MLDSA65PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> EvidenceSigner:
        if len(seed) != 32:
            raise ValueError("ML-DSA-65 seed must be exactly 32 bytes")
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as exc:
            raise RuntimeError("cryptography ML-DSA support is required; signing is disabled") from exc
        return cls(mldsa.MLDSA65PrivateKey.from_seed_bytes(seed))

    @property
    def public_key_bytes(self) -> bytes:
        return self._public_bytes

    def sign(self, manifest: dict[str, Any]) -> dict[str, str]:
        payload = canonical_json(manifest)
        return {
            "algorithm": "ML-DSA-65",
            "key_id": self.key_id,
            "manifest_sha256": hashlib.sha256(payload).hexdigest(),
            "signature_base64": base64.b64encode(self._private_key.sign(payload)).decode("ascii"),
        }


def verify_evidence(manifest: dict[str, Any], envelope: dict[str, str], public_key_bytes: bytes) -> bool:
    if not isinstance(envelope, dict) or set(envelope) != {
        "algorithm", "key_id", "manifest_sha256", "signature_base64",
    }:
        raise ValueError("evidence signature envelope is invalid")
    if envelope["algorithm"] != "ML-DSA-65":
        raise ValueError("unsupported evidence signature algorithm")
    provided_key_id = envelope["key_id"]
    provided_manifest_digest = envelope["manifest_sha256"]
    signature_base64 = envelope["signature_base64"]
    if (
        not isinstance(provided_key_id, str)
        or not isinstance(provided_manifest_digest, str)
        or not isinstance(signature_base64, str)
        or len(signature_base64) > MAX_SIGNATURE_BASE64_CHARS
    ):
        raise ValueError("evidence signature envelope is invalid")
    expected_key_id = hashlib.sha256(public_key_bytes).hexdigest()[:24]
    if provided_key_id != expected_key_id:
        raise ValueError("evidence signer key id mismatch")
    payload = canonical_json(manifest)
    if provided_manifest_digest != hashlib.sha256(payload).hexdigest():
        raise ValueError("evidence manifest digest mismatch")
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        signature = base64.b64decode(signature_base64, validate=True)
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key_bytes).verify(signature, payload)
    except ImportError as exc:
        raise RuntimeError("cryptography ML-DSA support is required; evidence is unverified") from exc
    except Exception as exc:
        raise ValueError("evidence signature verification failed") from exc
    return True


def load_evidence_public_keyring(raw: bytes) -> dict[str, bytes]:
    """Load the public keys explicitly trusted by the configured keyring."""
    if len(raw) > 1_048_576:
        raise ValueError("evidence public keyring exceeds size limit")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("evidence public keyring contains duplicate fields")
            result[key] = value
        return result

    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("evidence public keyring is invalid") from exc
    if not isinstance(document, dict) or set(document) != {"algorithm", "keys"} or document["algorithm"] != "ML-DSA-65":
        raise ValueError("evidence public keyring is invalid")
    entries = document["keys"]
    if not isinstance(entries, dict) or not 1 <= len(entries) <= 32:
        raise ValueError("evidence public keyring is invalid")
    keys: dict[str, bytes] = {}
    for kid, encoded in entries.items():
        if not isinstance(kid, str) or len(kid) != 24 or not isinstance(encoded, str):
            raise ValueError("evidence public keyring entry is invalid")
        try:
            public_key = base64.b64decode(encoded, validate=True)
        except (ValueError, UnicodeEncodeError) as exc:
            raise ValueError("evidence public keyring entry is invalid") from exc
        expected_kid = hashlib.sha256(public_key).hexdigest()[:24]
        if kid != expected_kid:
            raise ValueError("evidence public keyring key id mismatch")
        keys[kid] = public_key
    return keys


def merge_evidence_public_keyring(raw: bytes, active_public_key_bytes: bytes) -> dict[str, bytes]:
    """Add the new active public key to a validated prior ring during rotation."""
    keys = load_evidence_public_keyring(raw) if raw else {}
    active_kid = hashlib.sha256(active_public_key_bytes).hexdigest()[:24]
    if active_kid in keys and keys[active_kid] != active_public_key_bytes:
        raise ValueError("evidence public keyring key id mismatch")
    keys[active_kid] = active_public_key_bytes
    if len(keys) > 32:
        raise ValueError("evidence public keyring exceeds key limit")
    return keys


def verify_evidence_with_keyring(
    manifest: dict[str, Any], envelope: dict[str, str], public_keys: dict[str, bytes],
) -> bool:
    if not isinstance(envelope, dict) or not isinstance(envelope.get("key_id"), str):
        raise ValueError("evidence signature envelope is invalid")
    if not isinstance(manifest, dict) or manifest.get("signer_key_id") != envelope["key_id"]:
        raise ValueError("evidence signer key id mismatch")
    public_key = public_keys.get(envelope["key_id"])
    if public_key is None:
        raise ValueError("evidence signer key is not trusted")
    return verify_evidence(manifest, envelope, public_key)


@dataclass(frozen=True)
class WormReceipt:
    version_id: str
    archive_sha256: str
    object_key: str
    manifest: dict[str, Any]
    signature: dict[str, str]
    provenance: str = "local_mock"


class InMemoryWormAdapter:
    """A local test adapter; it does not provide real immutable retention."""

    def __init__(self) -> None:
        self._versions: dict[tuple[str, str], tuple[bytes, str]] = {}

    provenance = "local_mock"

    def key_for(self, archive_sha256: str) -> str:
        return f"evidence/{archive_sha256}"

    def put(self, archive: bytes, *, object_key: str, retain_until: str) -> str:
        if len(archive) > MAX_ARCHIVE_BYTES:
            raise ValueError("evidence archive exceeds the allowed size")
        for (stored_key, version_id), (stored_archive, stored_until) in self._versions.items():
            if stored_key != object_key:
                continue
            if stored_archive != archive:
                raise ValueError("content-addressed evidence key collision")
            if _parse_time(retain_until) > _parse_time(stored_until):
                self._versions[(stored_key, version_id)] = (stored_archive, retain_until)
            return version_id
        version_id = str(uuid4())
        self._versions[(object_key, version_id)] = (archive, retain_until)
        return version_id

    def read(self, object_key: str, version_id: str) -> bytes:
        return self._versions[(object_key, version_id)][0]

    def verify_retention(self, object_key: str, version_id: str, *, retain_until: str, now: str) -> bool:
        stored_until = _parse_time(self._versions[(object_key, version_id)][1])
        return stored_until >= _parse_time(retain_until) and stored_until > _parse_time(now)


class WormStore(Protocol):
    provenance: str

    def key_for(self, archive_sha256: str) -> str: ...

    def put(self, archive: bytes, *, object_key: str, retain_until: str) -> str: ...

    def read(self, object_key: str, version_id: str) -> bytes: ...

    def verify_retention(self, object_key: str, version_id: str, *, retain_until: str, now: str) -> bool: ...


class S3ObjectLockAdapter:
    """S3-compatible versioned store that verifies per-version COMPLIANCE retention."""

    def __init__(
        self, client: Any, *, bucket: str, prefix: str, kms_key_id: str | None,
        provenance: str = "aws_s3_object_lock",
    ):
        normalized_prefix = prefix.strip("/")
        if (not bucket or not normalized_prefix or ".." in normalized_prefix.split("/")
                or provenance not in {"aws_s3_object_lock", "minio_object_lock"}
                or provenance == "aws_s3_object_lock" and not kms_key_id
                or provenance == "minio_object_lock" and kms_key_id is not None):
            raise ValueError("S3 bucket, safe evidence prefix and provider encryption configuration are required")
        self._client = client
        self._bucket = bucket
        self._prefix = normalized_prefix + "/"
        self._kms_key_id = kms_key_id
        self.provenance = provenance

    def key_for(self, archive_sha256: str) -> str:
        if len(archive_sha256) != 64 or any(char not in "0123456789abcdef" for char in archive_sha256):
            raise ValueError("archive SHA-256 is invalid")
        return f"{self._prefix}{archive_sha256}"

    def _check_key(self, object_key: str) -> None:
        if not object_key.startswith(self._prefix) or object_key.startswith("/") or ".." in object_key.split("/"):
            raise ValueError("evidence object key is outside the configured S3 prefix")

    def put(self, archive: bytes, *, object_key: str, retain_until: str) -> str:
        self._check_key(object_key)
        _parse_time(retain_until)
        if len(archive) > MAX_ARCHIVE_BYTES:
            raise ValueError("evidence archive exceeds the allowed size")
        if object_key != self.key_for(hashlib.sha256(archive).hexdigest()):
            raise ValueError("evidence object key does not match the archive digest")
        try:
            request = dict(
                Bucket=self._bucket,
                Key=object_key,
                Body=archive,
                ContentType="application/gzip",
                ChecksumAlgorithm="SHA256",
                IfNoneMatch="*",
            )
            if self._kms_key_id:
                request.update(ServerSideEncryption="aws:kms", SSEKMSKeyId=self._kms_key_id)
            result = self._client.put_object(**request)
        except Exception as exc:
            response = getattr(exc, "response", {})
            metadata = response.get("ResponseMetadata", {}) if isinstance(response, dict) else {}
            details = response.get("Error", {}) if isinstance(response, dict) else {}
            if not (metadata.get("HTTPStatusCode") == 412 or details.get("Code") == "PreconditionFailed"):
                raise
            return self._reuse_existing(object_key, archive, retain_until)
        version_id = result.get("VersionId")
        if not isinstance(version_id, str) or not version_id or version_id == "null":
            raise ValueError("S3 did not return an immutable object version")
        if self._kms_key_id and (
            result.get("ServerSideEncryption") != "aws:kms"
            or result.get("SSEKMSKeyId") != self._kms_key_id
        ):
            raise ValueError("S3 did not confirm the configured SSE-KMS key")
        return version_id

    def _reuse_existing(self, object_key: str, archive: bytes, retain_until: str) -> str:
        result = self._client.get_object(Bucket=self._bucket, Key=object_key)
        version_id = result.get("VersionId")
        body = result["Body"]
        try:
            if (not isinstance(version_id, str) or not version_id or version_id == "null"
                    or self._kms_key_id and (
                        result.get("ServerSideEncryption") != "aws:kms"
                        or result.get("SSEKMSKeyId") != self._kms_key_id
                    )):
                raise ValueError("S3 existing evidence version or encryption is invalid")
            stored = body.read(MAX_ARCHIVE_BYTES + 1)
            if len(stored) > MAX_ARCHIVE_BYTES or stored != archive:
                raise ValueError("S3 content-addressed evidence does not match the archive")
        finally:
            body.close()
        retention = self._client.get_object_retention(
            Bucket=self._bucket, Key=object_key, VersionId=version_id,
        )
        stored_until = _parse_time(retention["RetainUntilDate"])
        requested_until = _parse_time(retain_until)
        if retention.get("Mode") != "COMPLIANCE":
            raise ValueError("S3 existing evidence version is not compliance locked")
        if stored_until < requested_until:
            self._client.put_object_retention(
                Bucket=self._bucket,
                Key=object_key,
                VersionId=version_id,
                Retention={"Mode": "COMPLIANCE", "RetainUntilDate": requested_until},
            )
        return version_id

    def read(self, object_key: str, version_id: str) -> bytes:
        self._check_key(object_key)
        if not version_id or version_id == "null":
            raise ValueError("S3 object version is required")
        result = self._client.get_object(Bucket=self._bucket, Key=object_key, VersionId=version_id)
        body = result["Body"]
        try:
            if result.get("VersionId") != version_id:
                raise ValueError("S3 returned a different evidence version")
            archive = body.read(MAX_ARCHIVE_BYTES + 1)
            if len(archive) > MAX_ARCHIVE_BYTES:
                raise ValueError("stored evidence archive exceeds the allowed size")
            return archive
        finally:
            body.close()

    def verify_retention(self, object_key: str, version_id: str, *, retain_until: str, now: str) -> bool:
        self._check_key(object_key)
        if not version_id or version_id == "null":
            return False
        retention = self._client.get_object_retention(Bucket=self._bucket, Key=object_key, VersionId=version_id)
        return (
            retention.get("Mode") == "COMPLIANCE"
            and _parse_time(retention["RetainUntilDate"]) >= _parse_time(retain_until)
            and _parse_time(retention["RetainUntilDate"]) > _parse_time(now)
        )


def capture_and_sign(
    *,
    target: dict[str, str],
    archive: bytes,
    signer: EvidenceSigner,
    store: WormStore,
    retain_until: str,
    now: str,
    items: list[dict[str, Any]] | None = None,
) -> WormReceipt:
    if _parse_time(retain_until) <= _parse_time(now):
        raise ValueError("evidence retention must extend beyond capture time")
    normalized_items = normalize_items(items)
    archive_digest = hashlib.sha256(archive).hexdigest()
    if len(archive) > MAX_ARCHIVE_BYTES:
        raise ValueError("evidence archive exceeds the allowed size")
    object_key = store.key_for(archive_digest)
    version_id = store.put(archive, object_key=object_key, retain_until=retain_until)
    manifest = {
        "schema_version": "1",
        "captured_at": _parse_time(now).isoformat().replace("+00:00", "Z"),
        "target": target,
        "archive_sha256": archive_digest,
        "archive_size": len(archive),
        "retention_until": _parse_time(retain_until).isoformat().replace("+00:00", "Z"),
        "object_key": object_key,
        "storage_version_id": version_id,
        "signer_key_id": signer.key_id,
        "items": normalized_items,
    }
    signature = signer.sign(manifest)
    stored = store.read(object_key, version_id)
    if hashlib.sha256(stored).hexdigest() != archive_digest:
        raise ValueError("stored evidence archive digest mismatch")
    if not store.verify_retention(object_key, version_id, retain_until=retain_until, now=now):
        raise ValueError("WORM retention is not verified")
    verify_evidence(manifest, signature, signer.public_key_bytes)
    return WormReceipt(version_id, archive_digest, object_key, manifest, signature, store.provenance)


def _parse_time(value: str | datetime) -> datetime:
    parsed = value if isinstance(value, datetime) else datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)
