import builtins
import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401

from qshield.evidence import (
    EvidenceSigner,
    InMemoryWormAdapter,
    canonical_json,
    capture_and_sign,
    load_evidence_public_keyring,
    merge_evidence_public_keyring,
    normalize_items,
    verify_evidence,
    verify_evidence_with_keyring,
)


def test_canonical_json_is_deterministic_utf8():
    assert canonical_json({"z": "á", "a": 1}) == b'{"a":1,"z":"\xc3\xa1"}'


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_canonical_json_rejects_non_finite_numbers(value):
    with pytest.raises(ValueError):
        canonical_json({"value": value})


def test_manifest_item_metadata_is_bounded_and_drops_unrecognized_fields():
    items = normalize_items(
        [
            {
                "name": "container_logs",
                "source": "kubernetes_api",
                "size": 512,
                "truncated": True,
                "status": "truncated",
                "sha256": "a" * 64,
                "secret": "must not enter the manifest",
            }
        ]
    )

    assert items == [
        {
            "name": "container_logs",
            "source": "kubernetes_api",
            "size": 512,
            "truncated": True,
            "status": "truncated",
            "sha256": "a" * 64,
        }
    ]
    with pytest.raises(ValueError, match="item"):
        normalize_items([{"name": "x"}])


@pytest.mark.parametrize("field, value", [("source", []), ("status", {})])
def test_manifest_item_enum_fields_reject_unhashable_values(field, value):
    item = {
        "name": "pod",
        "source": "kubernetes_api",
        "size": 0,
        "truncated": False,
        "status": "collected",
    }
    item[field] = value

    with pytest.raises(ValueError, match="evidence item"):
        normalize_items([item])


@pytest.mark.parametrize(
    "envelope",
    [
        {},
        {"algorithm": "ML-DSA-65", "key_id": "a" * 24, "manifest_sha256": "b" * 64},
        {"algorithm": "ML-DSA-65", "key_id": "a" * 24, "manifest_sha256": "b" * 64,
         "signature_base64": "", "untrusted": "field"},
        {"algorithm": "ML-DSA-65", "key_id": "a" * 24, "manifest_sha256": "b" * 64,
         "signature_base64": "A" * 16_385},
    ],
)
def test_verify_rejects_malformed_or_oversized_signature_envelopes(envelope):
    with pytest.raises(ValueError, match="envelope is invalid"):
        verify_evidence({}, envelope, b"")


def test_real_mldsa_signature_round_trip_and_mutation_rejection():
    signer = EvidenceSigner.generate()
    manifest = {"schema_version": "1", "target": {"uid": "uid-1"}, "items": []}
    signed = signer.sign(manifest)

    verify_evidence(manifest, signed, signer.public_key_bytes)

    with pytest.raises(ValueError, match="manifest digest"):
        verify_evidence({**manifest, "target": {"uid": "uid-2"}}, signed, signer.public_key_bytes)


def test_evidence_keyring_supports_overlap_and_revocation(monkeypatch):
    active = b"active public key"
    previous = b"previous public key"
    active_kid = hashlib.sha256(active).hexdigest()[:24]
    previous_kid = hashlib.sha256(previous).hexdigest()[:24]
    prior_ring = json.dumps({
        "algorithm": "ML-DSA-65",
        "keys": {previous_kid: base64.b64encode(previous).decode("ascii")},
    }).encode()

    overlapping_keys = merge_evidence_public_keyring(prior_ring, active)
    overlapping = load_evidence_public_keyring(json.dumps({
        "algorithm": "ML-DSA-65",
        "keys": {kid: base64.b64encode(key).decode("ascii") for kid, key in overlapping_keys.items()},
    }).encode())
    assert overlapping[previous_kid] == previous
    checked = []
    monkeypatch.setattr("qshield.evidence.verify_evidence", lambda _manifest, _envelope, key: checked.append(key) or True)
    assert verify_evidence_with_keyring(
        {"signer_key_id": previous_kid}, {"key_id": previous_kid}, overlapping,
    )
    assert checked == [previous]
    assert len(overlapping) == 2
    revoked = load_evidence_public_keyring(json.dumps({
        "algorithm": "ML-DSA-65", "keys": {active_kid: base64.b64encode(active).decode("ascii")},
    }).encode())
    assert len(revoked) == 1
    with pytest.raises(ValueError, match="not trusted"):
        verify_evidence_with_keyring(
            {"signer_key_id": previous_kid}, {"key_id": previous_kid},
            revoked,
        )


def test_evidence_keyring_requires_manifest_and_signature_key_ids_to_match():
    active = b"active public key"
    kid = hashlib.sha256(active).hexdigest()[:24]
    with pytest.raises(ValueError, match="key id mismatch"):
        verify_evidence_with_keyring({"signer_key_id": "different"}, {"key_id": kid}, {kid: active})


@pytest.mark.parametrize("raw", [
    pytest.param(b"not json", id="invalid-json"),
    pytest.param(b'{"algorithm":"other","keys":{}}', id="unsupported-algorithm"),
    pytest.param(b'{"algorithm":"ML-DSA-65","keys":{},"keys":{}}', id="duplicate-key"),
    pytest.param(b" " * 1_048_577, id="oversized-config"),
])
def test_evidence_keyring_rejects_invalid_or_oversized_config(raw):
    with pytest.raises(ValueError, match="keyring"):
        load_evidence_public_keyring(raw)


def test_capture_requires_retention_and_verifiable_worm_receipt():
    signer = EvidenceSigner.generate()
    store = InMemoryWormAdapter()
    archive = b"normalized fixture data"

    receipt = capture_and_sign(
        target={"cluster": "local-test", "namespace": "boutique", "name": "paymentservice-a", "uid": "uid-a", "resource_version": "12"},
        archive=archive,
        signer=signer,
        store=store,
        retain_until="2030-01-01T00:00:00Z",
        now="2026-12-07T00:00:00Z",
        items=[{"name": "pod", "source": "kubernetes_api", "size": 64, "truncated": False, "status": "collected"}],
    )

    assert receipt.archive_sha256 == hashlib.sha256(archive).hexdigest()
    assert verify_evidence(receipt.manifest, receipt.signature, signer.public_key_bytes)
    assert store.verify_retention(
        receipt.object_key, receipt.version_id, retain_until="2030-01-01T00:00:00Z", now="2026-12-08T00:00:00Z"
    )


def test_capture_validates_manifest_items_before_worm_write():
    class RecordingStore(InMemoryWormAdapter):
        def __init__(self):
            super().__init__()
            self.put_calls = 0

        def put(self, archive, *, object_key, retain_until):
            self.put_calls += 1
            return super().put(archive, object_key=object_key, retain_until=retain_until)

    store = RecordingStore()
    with pytest.raises(ValueError, match="evidence item"):
        capture_and_sign(
            target={"cluster": "local-test", "namespace": "boutique", "name": "paymentservice-a", "uid": "uid-a"},
            archive=b"normalized fixture data",
            signer=EvidenceSigner.generate(),
            store=store,
            retain_until="2030-01-01T00:00:00Z",
            now="2026-12-07T00:00:00Z",
            items=[{"name": "pod"}],
        )

    assert store.put_calls == 0


def test_in_memory_worm_retry_reuses_content_version_and_extends_mock_retention():
    store = InMemoryWormAdapter()
    archive = b"same normalized evidence"
    object_key = store.key_for(hashlib.sha256(archive).hexdigest())
    first = store.put(archive, object_key=object_key, retain_until="2030-01-01T00:00:00Z")
    retry = store.put(archive, object_key=object_key, retain_until="2030-01-02T00:00:00Z")

    assert retry == first
    assert len(store._versions) == 1
    assert store.verify_retention(
        object_key, first, retain_until="2030-01-02T00:00:00Z", now="2026-12-09T00:00:00Z"
    )
    with pytest.raises(ValueError, match="content-addressed evidence key collision"):
        store.put(b"different evidence", object_key=object_key, retain_until="2030-01-02T00:00:00Z")


def test_capture_fails_when_retention_is_expired():
    signer = EvidenceSigner.generate()

    with pytest.raises(ValueError, match="retention"):
        capture_and_sign(
            target={"cluster": "local-test", "namespace": "boutique", "name": "paymentservice-a", "uid": "uid-a", "resource_version": "12"},
            archive=b"fixture",
            signer=signer,
            store=InMemoryWormAdapter(),
            retain_until="2026-12-06T00:00:00Z",
            now="2026-12-07T00:00:00Z",
        )


def test_missing_mldsa_backend_fails_closed(monkeypatch):
    original_import = builtins.__import__

    def import_without_mldsa(name, globalns=None, localns=None, fromlist=(), level=0):
        if name == "cryptography.hazmat.primitives.asymmetric" and "mldsa" in fromlist:
            raise ImportError("simulated missing ML-DSA backend")
        return original_import(name, globalns, localns, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", import_without_mldsa)
    with pytest.raises(RuntimeError, match="ML-DSA support is required"):
        EvidenceSigner.generate()
