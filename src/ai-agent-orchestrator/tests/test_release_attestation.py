from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from qshield.release_attestation import (
    KMS_ALGORITHM,
    SCHEMA,
    _kms_message,
    build_manifest,
    canonical_json,
    sign_with_kms,
    validate_manifest,
    verify_signature,
    verify_sbom_files,
    verify_manifest_inputs,
    verify_with_kms,
)


class ReleaseAttestationTests(unittest.TestCase):
    def fixture(self, root: Path, count: int = 23):
        # Use the TemporaryDirectory itself as the SBOM root. Windows sandboxed
        # runners may deny creating a second nested temp directory.
        sbom_dir = root
        actual_names = [
            "ai-agent-orchestrator", "argocd", "pqc-nginx", "cartservice", "checkoutservice", "cloudflared",
            "currencyservice", "emailservice", "frontend", "grafana", "kyverno/background-controller",
            "kyverno/cleanup-controller", "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre",
            "kyverno/readiness-checker", "kyverno/reports-controller", "paymentservice",
            "productcatalogservice", "prometheus", "recommendationservice", "redis",
            "shippingservice",
        ]
        names = actual_names[:count]
        images = {}
        sboms = {}
        for index, name in enumerate(names):
            image_digest = "sha256:" + f"{index + 1:064x}"
            content = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": name}]}, separators=(",", ":")).encode()
            filename = name.replace("/", "__") + ".cdx.json"
            (sbom_dir / filename).write_bytes(content)
            images[name] = f"310649434686.dkr.ecr.ap-southeast-2.amazonaws.com/quantumshield/{name}@{image_digest}"
            sboms[name] = {"file": filename, "sha256": hashlib.sha256(content).hexdigest()}
        report = {
            "account": "310649434686",
            "region": "ap-southeast-2",
            "tag": "qs-20261229010203-aaaaaaaaaaaa-1234abcd",
            "sourceCommit": "a" * 40,
            "sourceTreeClean": True,
            "images": images,
            "sboms": sboms,
        }
        probe = {
            "schema": "quantumshield.pqc-eks-runtime-evidence.v1",
            "scope": "aws_eks_runtime_operator_probe",
            "status": "PASS",
            "aws_project_id": "310649434686",
            "region": "ap-southeast-2",
            "gitops_commit": "b" * 40,
            "gateway_image_digest": images["pqc-nginx"].rsplit("@", 1)[1],
            "observed_at_utc": "2026-12-29T00:00:00Z",
            "handshake": {
                "hybrid_group": "X25519MLKEM768",
                "certificate_chain_verified": True,
                "classical_only_rejected": True,
                "certificate_sha256": "c" * 64,
            },
        }
        return sbom_dir, report, probe

    def test_builds_manifest_binding_all_image_digests_sboms_and_runtime_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        self.assertEqual(manifest["schema"], SCHEMA)
        self.assertEqual(len(manifest["images"]), 23)
        self.assertEqual(manifest["pqc_probe"]["hybrid_group"], "X25519MLKEM768")
        self.assertEqual(manifest["pqc_probe"]["gitops_commit"], "b" * 40)
        self.assertGreater(len(canonical_json(manifest)), 4096)

    def test_probe_is_bound_to_last_deployed_commit_while_attestation_targets_candidate_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            probe["gitops_commit"] = "c" * 40
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        self.assertEqual(manifest["gitops_commit"], "b" * 40)
        self.assertEqual(manifest["pqc_probe"]["gitops_commit"], "c" * 40)

    def test_candidate_image_probe_scope_is_accepted_and_signed_into_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            probe["scope"] = "aws_eks_candidate_image_probe"
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        self.assertEqual(manifest["pqc_probe"]["scope"], "aws_eks_candidate_image_probe")

    def test_rejects_publisher_report_without_clean_source_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            report["sourceTreeClean"] = False
            with self.assertRaisesRegex(ValueError, "clean source commit"):
                build_manifest(report, sbom_dir, probe, "b" * 40)

    def test_rejects_mismatched_pqc_gateway_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            probe["gateway_image_digest"] = "sha256:" + "f" * 64
            with self.assertRaisesRegex(ValueError, "gateway digest"):
                build_manifest(report, sbom_dir, probe, "b" * 40)

    def test_rejects_probe_from_local_or_unbound_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            probe["scope"] = "loopback_handshake_unbound"
            with self.assertRaisesRegex(ValueError, "runtime-bound"):
                build_manifest(report, sbom_dir, probe, "b" * 40)

    def test_rejects_sbom_bytes_that_do_not_match_publisher_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary), count=3)
            (sbom_dir / "pqc-nginx.cdx.json").write_text('{"bomFormat":"CycloneDX","components":[]}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "SBOM bytes do not match"):
                build_manifest(report, sbom_dir, probe, "b" * 40)

    def test_verifier_checks_every_sbom_against_signed_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
            self.assertEqual(verify_sbom_files(manifest, sbom_dir), 23)
            (sbom_dir / "pqc-nginx.cdx.json").write_text(
                '{"bomFormat":"CycloneDX","components":[]}', encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "signed hash"):
                verify_sbom_files(manifest, sbom_dir)

    def test_rejects_release_tag_source_commit_mismatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            report["tag"] = "qs-20261229010203-bbbbbbbbbbbb-1234abcd"
            with self.assertRaisesRegex(ValueError, "source prefix"):
                build_manifest(report, sbom_dir, probe, "b" * 40)

    def test_signing_rejects_manifest_not_rebuilt_from_the_supplied_release_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
            self.assertTrue(verify_manifest_inputs(manifest, report, sbom_dir, probe))
            manifest["images"]["frontend"][0] = "sha256:" + "f" * 64
            with self.assertRaisesRegex(ValueError, "does not match the supplied"):
                verify_manifest_inputs(manifest, report, sbom_dir, probe)

    def test_manifest_over_kms_raw_limit_uses_external_mu(self):
        private_key = mldsa.MLDSA65PrivateKey.generate()
        public_der = private_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        key_arn = "arn:aws:kms:ap-southeast-2:310649434686:key/00000000-0000-0000-0000-000000000001"
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary))
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        payload = canonical_json(manifest)
        self.assertGreater(len(payload), 4096)
        expected_mu, expected_type = _kms_message(payload, public_der)
        self.assertEqual(expected_type, "EXTERNAL_MU")
        self.assertEqual(len(expected_mu), 64)

        class FakeKms:
            def __init__(self):
                self.original_payload = payload
                self.original_signature = None

            def describe_key(self, **_kwargs):
                return {"KeyMetadata": {"Arn": key_arn, "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "Enabled": True}}

            def get_public_key(self, **_kwargs):
                return {"KeyId": key_arn, "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "SigningAlgorithms": [KMS_ALGORITHM], "PublicKey": public_der}

            def sign(self, **kwargs):
                self.request = kwargs
                # AWS KMS EXTERNAL_MU is equivalent to signing the original
                # message with RAW; this models that wire/API behavior.
                self.original_signature = private_key.sign(self.original_payload)
                return {"KeyId": key_arn, "SigningAlgorithm": KMS_ALGORITHM, "Signature": self.original_signature}

            def verify(self, **kwargs):
                self.verify_request = kwargs
                self.asserted_mu = kwargs["Message"] == expected_mu
                if self.asserted_mu:
                    private_key.public_key().verify(kwargs["Signature"], self.original_payload)
                return {
                    "KeyId": key_arn,
                    "SignatureValid": self.asserted_mu,
                    "SigningAlgorithm": KMS_ALGORITHM,
                }

        fake = FakeKms()
        with patch("boto3.client", return_value=fake):
            envelope, returned_public = sign_with_kms(manifest, key_arn, "ap-southeast-2")
        self.assertEqual(fake.request["MessageType"], "EXTERNAL_MU")
        self.assertEqual(fake.request["Message"], expected_mu)
        self.assertEqual(fake.request["SigningAlgorithm"], KMS_ALGORITHM)
        self.assertEqual(returned_public, public_der)
        self.assertEqual(envelope["message_type"], "EXTERNAL_MU")
        self.assertTrue(verify_signature(manifest, envelope, public_der, key_arn, hashlib.sha256(public_der).hexdigest()))
        with patch("boto3.client", return_value=fake):
            self.assertTrue(verify_with_kms(manifest, envelope, key_arn, "ap-southeast-2"))
        self.assertEqual(fake.verify_request["MessageType"], "EXTERNAL_MU")
        self.assertEqual(fake.verify_request["Message"], expected_mu)

    def test_offline_verifier_accepts_kms_style_der_signature_and_rejects_tampering(self):
        key = mldsa.MLDSA65PrivateKey.generate()
        public_der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary), count=3)
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        key_arn = "arn:aws:kms:ap-southeast-2:310649434686:key/00000000-0000-0000-0000-000000000001"
        signature = key.sign(canonical_json(manifest))
        import base64

        envelope = {
            "schema": "quantumshield.release-signature.v1",
            "algorithm": "ML-DSA-65",
            "signing_algorithm": KMS_ALGORITHM,
            "message_type": "RAW",
            "kms_key_arn": key_arn,
            "public_key_der_sha256": hashlib.sha256(public_der).hexdigest(),
            "manifest_sha256": hashlib.sha256(canonical_json(manifest)).hexdigest(),
            "signature_base64": base64.b64encode(signature).decode("ascii"),
        }
        self.assertTrue(verify_signature(manifest, envelope, public_der, key_arn, hashlib.sha256(public_der).hexdigest()))
        changed = dict(manifest)
        changed["gitops_commit"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "manifest bytes"):
            verify_signature(changed, envelope, public_der, key_arn, hashlib.sha256(public_der).hexdigest())

    def test_kms_sign_adapter_requires_ml_dsa_65_and_raw_algorithm(self):
        private_key = mldsa.MLDSA65PrivateKey.generate()
        public_der = private_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

        key_arn = "arn:aws:kms:ap-southeast-2:310649434686:key/00000000-0000-0000-0000-000000000001"

        class FakeKms:
            def __init__(self, arn: str):
                self.key_arn = arn

            def describe_key(self, **_kwargs):
                return {"KeyMetadata": {"Arn": self.key_arn, "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "Enabled": True}}

            def get_public_key(self, **_kwargs):
                return {"KeyId": self.key_arn, "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "SigningAlgorithms": [KMS_ALGORITHM], "PublicKey": public_der}

            def sign(self, **kwargs):
                self.request = kwargs
                return {"KeyId": self.key_arn, "SigningAlgorithm": KMS_ALGORITHM, "Signature": private_key.sign(kwargs["Message"])}

        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary), count=3)
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        fake = FakeKms(key_arn)
        with patch("boto3.client", return_value=fake):
            envelope, returned_public = sign_with_kms(manifest, key_arn, "ap-southeast-2")
        self.assertEqual(fake.request["MessageType"], "RAW")
        self.assertEqual(fake.request["SigningAlgorithm"], KMS_ALGORITHM)
        self.assertEqual(returned_public, public_der)
        self.assertTrue(verify_signature(manifest, envelope, public_der, key_arn, hashlib.sha256(public_der).hexdigest()))

    def test_offline_verifier_requires_a_public_key_fingerprint_from_outside_the_envelope(self):
        key = mldsa.MLDSA65PrivateKey.generate()
        public_der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary), count=3)
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        key_arn = "arn:aws:kms:ap-southeast-2:310649434686:key/00000000-0000-0000-0000-000000000001"
        import base64

        envelope = {
            "schema": "quantumshield.release-signature.v1",
            "algorithm": "ML-DSA-65",
            "signing_algorithm": KMS_ALGORITHM,
            "message_type": "RAW",
            "kms_key_arn": key_arn,
            "public_key_der_sha256": hashlib.sha256(public_der).hexdigest(),
            "manifest_sha256": hashlib.sha256(canonical_json(manifest)).hexdigest(),
            "signature_base64": base64.b64encode(key.sign(canonical_json(manifest))).decode("ascii"),
        }
        with self.assertRaisesRegex(ValueError, "independently trusted fingerprint"):
            verify_signature(manifest, envelope, public_der, key_arn, "0" * 64)

    def test_online_verifier_asks_kms_to_verify_with_the_expected_key_arn(self):
        key = mldsa.MLDSA65PrivateKey.generate()
        public_der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        key_arn = "arn:aws:kms:ap-southeast-2:310649434686:key/00000000-0000-0000-0000-000000000001"
        with tempfile.TemporaryDirectory() as temporary:
            sbom_dir, report, probe = self.fixture(Path(temporary), count=3)
            manifest = build_manifest(report, sbom_dir, probe, "b" * 40)
        import base64

        envelope = {
            "schema": "quantumshield.release-signature.v1",
            "algorithm": "ML-DSA-65",
            "signing_algorithm": KMS_ALGORITHM,
            "message_type": "RAW",
            "kms_key_arn": key_arn,
            "public_key_der_sha256": hashlib.sha256(public_der).hexdigest(),
            "manifest_sha256": hashlib.sha256(canonical_json(manifest)).hexdigest(),
            "signature_base64": base64.b64encode(key.sign(canonical_json(manifest))).decode("ascii"),
        }

        class FakeKms:
            def describe_key(self, **_kwargs):
                return {"KeyMetadata": {"Arn": key_arn, "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "Enabled": True}}

            def get_public_key(self, **_kwargs):
                return {"KeyId": key_arn, "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "SigningAlgorithms": [KMS_ALGORITHM], "PublicKey": public_der}

            def verify(self, **kwargs):
                self.request = kwargs
                key.public_key().verify(kwargs["Signature"], kwargs["Message"])
                return {"KeyId": kwargs["KeyId"], "SignatureValid": True, "SigningAlgorithm": kwargs["SigningAlgorithm"]}

        fake = FakeKms()
        with patch("boto3.client", return_value=fake):
            self.assertTrue(verify_with_kms(manifest, envelope, key_arn, "ap-southeast-2"))
        self.assertEqual(fake.request["KeyId"], key_arn)
        self.assertEqual(fake.request["MessageType"], "RAW")
        self.assertEqual(fake.request["SigningAlgorithm"], KMS_ALGORITHM)


if __name__ == "__main__":
    unittest.main()
