import hashlib
import json
import os
import sqlite3
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from uuid import UUID

import pytest

from qshield.contracts import FalcoAlert, IsolationProbeReport, PodTarget
from qshield.evidence import MLDSA65_SIGNATURE_BASE64_CHARS, canonical_json
from qshield.repository import IncidentRepository, secure_sqlite_file_permissions


def _alert(output="email user@example.com", *, rule="safe canary", uuid="evt-1", provenance="synthetic_replay"):
    return FalcoAlert(
        uuid=uuid,
        source="syscall",
        provenance=provenance,
        rule=rule,
        priority="Warning",
        output=output,
        output_fields={},
    )


def _target():
    return PodTarget(
        cluster="local-test",
        namespace="boutique",
        name="paymentservice-a",
        uid="4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
    )


def _evidence(target, digest="a" * 64, version="worm-v1"):
    manifest = {
        "schema_version": "1", "captured_at": "2026-12-09T00:00:00Z",
        "target": target, "archive_sha256": digest, "archive_size": 1,
        "retention_until": "2027-12-09T00:00:00Z", "object_key": f"sha256/{digest}",
        "storage_version_id": version, "signer_key_id": "local-key", "items": [],
    }
    return {
        "status": "EVIDENCE_VERIFIED", "archive_sha256": digest, "version_id": version,
        "object_key": manifest["object_key"], "manifest": manifest,
        "signature": {
            "algorithm": "ML-DSA-65", "key_id": "local-key",
            "manifest_sha256": hashlib.sha256(canonical_json(manifest)).hexdigest(),
            "signature_base64": "A" * MLDSA65_SIGNATURE_BASE64_CHARS,
        },
        "provenance": "local_mock",
    }


@pytest.mark.skipif(os.name != "posix" or not hasattr(os, "O_NOFOLLOW"), reason="POSIX no-follow SQLite file mode")
def test_persistent_database_is_private(tmp_path):
    database = tmp_path / "incidents.sqlite"
    IncidentRepository(database)
    assert stat.S_IMODE(database.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix" or not hasattr(os, "O_NOFOLLOW"), reason="POSIX no-follow SQLite file mode")
def test_new_sqlite_database_is_created_private(tmp_path):
    database = tmp_path / "new-checkpoints.sqlite"

    secure_sqlite_file_permissions(database)

    assert database.is_file()
    assert stat.S_IMODE(database.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix" or not hasattr(os, "O_NOFOLLOW"), reason="POSIX no-follow SQLite file mode")
def test_sqlite_permission_hardening_fails_when_parent_is_missing(tmp_path):
    database = tmp_path / "missing" / "checkpoints.sqlite"

    with pytest.raises(FileNotFoundError):
        secure_sqlite_file_permissions(database)


@pytest.mark.skipif(os.name != "posix" or not hasattr(os, "O_NOFOLLOW"), reason="POSIX no-follow open")
def test_sqlite_permission_hardening_rejects_symlink_without_changing_target(tmp_path):
    target = tmp_path / "unrelated.sqlite"
    link = tmp_path / "checkpoints.sqlite"
    target.write_bytes(b"unrelated data")
    target.chmod(0o644)
    link.symlink_to(target)

    with pytest.raises(OSError):
        secure_sqlite_file_permissions(link)

    assert stat.S_IMODE(target.stat().st_mode) == 0o644


@pytest.mark.skipif(os.name != "posix" or not hasattr(os, "O_NOFOLLOW"), reason="POSIX no-follow SQLite file mode")
def test_existing_sqlite_database_and_journals_are_private(tmp_path):
    database = tmp_path / "checkpoints.sqlite"
    files = [database, Path(f"{database}-wal"), Path(f"{database}-shm")]
    for path in files:
        path.write_bytes(b"sqlite state")
        path.chmod(0o644)

    secure_sqlite_file_permissions(database)

    assert [stat.S_IMODE(path.stat().st_mode) for path in files] == [0o600] * 3


def _approval_ready_repo():
    repo = IncidentRepository(":memory:")
    incident, _ = repo.accept(_alert(), _target())
    digest = "c" * 64
    repo.set_evidence(incident["id"], _evidence({**incident["target"], "resource_version": "12"}, digest, "v1"))
    repo.set_rca(
        incident["id"],
        {"summary": "canary event", "severity": "low", "confidence": 0.9, "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "observe"},
    )
    decision = {
        "decision": "approve",
        "actor": "operator-1",
        "incident_id": incident["id"],
        "pod_uid": str(_target().uid),
        "resource_version": "12",
        "evidence_sha256": digest,
        "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
    }
    return repo, incident, decision


def _isolated_verified_repo():
    repo, incident, approval = _approval_ready_repo()
    repo.set_decision(incident["id"], approval)
    repo.set_containment(incident["id"], "APPLIED_UNVERIFIED")
    report = IsolationProbeReport.model_validate({
        "probe_id": "8d55d7f7-3f67-4338-8ef0-461bb1c2aef5",
        "incident_id": incident["id"],
        "cluster": "local-test",
        "namespace": "boutique",
        "pod_name": "paymentservice-a",
        "pod_uid": str(_target().uid),
        "source_pod_uid": "952281b1-b193-4b85-bba4-0db273a2a06f",
        "sibling_pod_uid": "c67e22d4-3b1d-4d68-9533-a5596bf8e588",
        "resource_version": "12",
        "probe_image_sha256": "dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616",
        "observed_at": datetime.now(timezone.utc),
        "checks": {
            "ingress_blocked": True,
            "egress_blocked": True,
            "source_to_sibling_reachable": True,
            "sibling_to_source_reachable": True,
            "service_excludes_target": True,
            "healthy_sibling_remains": True,
            "target_still_quarantined": True,
            "source_probe_removed": True,
        },
    })
    repo.record_probe_verification(incident["id"], report, actor="probe-verifier")
    release = {
        **approval,
        "action": "release_pod_isolation",
        "resource_version": "13",
    }
    return repo, incident, release


def test_accept_deduplicates_for_sixty_seconds_and_never_stores_raw_output():
    repo = IncidentRepository(":memory:")
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    first, created = repo.accept(_alert(), _target(), now=now)
    duplicate, created_again = repo.accept(
        _alert("changed output with secret"), _target(), now=now + timedelta(seconds=59)
    )

    assert created
    assert not created_again
    assert duplicate["id"] == first["id"]
    assert duplicate["occurrence_count"] == 2
    assert "user@example.com" not in str(duplicate)
    assert "changed output with secret" not in str(duplicate)


def test_pending_new_pagination_uses_created_at_and_id_cursor():
    repo = IncidentRepository(":memory:")
    start = datetime(2026, 12, 8, tzinfo=timezone.utc)
    first, _ = repo.accept(_alert(rule="first"), _target(), now=start)
    second, _ = repo.accept(_alert(rule="second"), _target(), now=start + timedelta(seconds=1))

    page = repo.pending_new(limit=1)
    next_page = repo.pending_new(limit=1, after=(page[-1]["created_at"], page[-1]["id"]))

    assert [incident["id"] for incident in page] == [first["id"]]
    assert [incident["id"] for incident in next_page] == [second["id"]]


def test_evidence_and_rca_result_transitions_atomically_to_approval():
    repo = IncidentRepository(":memory:")
    incident, _ = repo.accept(_alert(), _target())
    evidence = _evidence({**incident["target"], "resource_version": "12"}, version="worm-v1")
    rca = {"summary": "Safe canary finding."}

    with pytest.raises(ValueError, match="verified evidence"):
        repo.set_evidence_result(incident["id"], {
            "status": "EVIDENCE_VERIFIED", "archive_sha256": "a" * 64,
            "version_id": "worm-v1", "manifest": evidence["manifest"],
        }, rca)
    assert repo.get(incident["id"])["status"] == "NEW"

    repo.set_evidence_result(incident["id"], evidence, rca)

    stored = repo.get(incident["id"])
    assert stored["status"] == "NEEDS_APPROVAL"
    assert stored["evidence"] == evidence
    assert stored["rca"] == rca


def test_count_verified_evidence_reports_only_persisted_signed_receipts():
    repo = IncidentRepository(":memory:")
    incident, _ = repo.accept(_alert(rule="signed"), _target())
    assert repo.count_verified_evidence() == 0

    with pytest.raises(ValueError, match="verified evidence"):
        repo.set_evidence(incident["id"], {
            "status": "EVIDENCE_VERIFIED", "archive_sha256": "d" * 64,
            "version_id": "worm-v1", "manifest": {"target": {**incident["target"], "resource_version": "12"}},
        })
    short_signature = _evidence({**incident["target"], "resource_version": "12"}, "d" * 64, "worm-v1")
    short_signature["signature"]["signature_base64"] = "A" * (MLDSA65_SIGNATURE_BASE64_CHARS - 4)
    with pytest.raises(ValueError, match="verified evidence"):
        repo.set_evidence(incident["id"], short_signature)
    assert repo.count_verified_evidence() == 0
    repo.set_evidence(
        incident["id"], _evidence({**incident["target"], "resource_version": "12"}, "d" * 64, "worm-v1")
    )
    unsigned, _ = repo.accept(_alert(rule="unsigned"), _target())

    assert unsigned["id"] != incident["id"]
    assert repo.count_verified_evidence() == 1


def test_same_rule_after_dedup_window_creates_new_incident():
    repo = IncidentRepository(":memory:")
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)

    first, _ = repo.accept(_alert(), _target(), now=now)
    later, created = repo.accept(_alert(), _target(), now=now + timedelta(seconds=61))

    assert created
    assert later["id"] != first["id"]


def test_real_falco_and_synthetic_replay_do_not_deduplicate_together():
    repo = IncidentRepository(":memory:")
    now = datetime.now(timezone.utc)

    replay, replay_created = repo.accept(_alert(provenance="synthetic_replay"), _target(), now=now)
    falco, falco_created = repo.accept(_alert(provenance="falco"), _target(), now=now)

    assert replay_created and falco_created
    assert replay["id"] != falco["id"]


def test_existing_database_rekeys_dedup_with_provenance(tmp_path):
    database = tmp_path / "incidents.sqlite"
    repo = IncidentRepository(database)
    incident, _ = repo.accept(_alert(), _target())
    old_key = hashlib.sha256(json.dumps(
        ["safe canary", "local-test", "boutique", str(_target().uid)],
        ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    with repo._connection() as connection:
        connection.execute("UPDATE incidents SET dedup_key=? WHERE id=?", (old_key, incident["id"]))
        connection.execute("PRAGMA user_version = 1")

    migrated = IncidentRepository(database)
    falco, created = migrated.accept(_alert(provenance="falco"), _target())
    with migrated._connection() as connection:
        migrated_key = connection.execute(
            "SELECT dedup_key FROM incidents WHERE id=?", (incident["id"],)
        ).fetchone()[0]
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == 2
    assert migrated_key != old_key
    assert created and falco["id"] != incident["id"]


def test_untrusted_rule_and_event_uuid_are_sanitized_before_storage():
    repo = IncidentRepository(":memory:")
    secret = "alice@example.com"

    incident, created = repo.accept(
        _alert(rule=f"credential access by {secret}", uuid=secret), _target()
    )
    duplicate, duplicate_created = repo.accept(
        _alert(rule="credential access by bob@example.com", uuid="bob@example.com"), _target()
    )

    assert created and not duplicate_created
    assert duplicate["id"] == incident["id"]
    assert incident["event"]["rule"] == "credential access by [REDACTED_EMAIL]"
    assert "uuid" not in incident["event"]
    assert secret not in str(incident)
    with repo._connection() as connection:
        dedup_key, event_json = connection.execute(
            "SELECT dedup_key, event_json FROM incidents WHERE id=?", (incident["id"],)
        ).fetchone()
    assert len(dedup_key) == 64
    assert secret not in dedup_key + event_json


def test_cannot_approve_before_evidence_and_rca():
    repo = IncidentRepository(":memory:")
    incident, _ = repo.accept(_alert(), _target())

    with pytest.raises(ValueError, match="verified evidence"):
        repo.set_decision(incident["id"], {})


def test_approval_binds_target_digest_action_and_expiry():
    repo = IncidentRepository(":memory:")
    incident, _ = repo.accept(_alert(), _target())
    digest = "a" * 64
    repo.set_evidence(
        incident["id"], _evidence({**incident["target"], "resource_version": "12"}, digest, "v1")
    )
    repo.set_rca(
        incident["id"],
        {"summary": "canary event", "severity": "low", "confidence": 0.9, "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "observe"},
    )
    decision = {
        "decision": "approve",
        "actor": "operator-1",
        "incident_id": incident["id"],
        "pod_uid": str(_target().uid),
        "resource_version": "12",
        "evidence_sha256": digest,
        "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
    }

    repo.set_decision(incident["id"], decision)
    repo.set_decision(incident["id"], decision)

    assert repo.get(incident["id"])["status"] == "APPROVED"
    preview = {"status": "PREVIEW", "provenance": "local_mock",
               "branch": f"remediation/{incident['id']}", "title": "Review remediation"}
    with pytest.raises(ValueError, match="not bound"):
        repo.set_remediation(incident["id"], "PREVIEW", {**preview, "raw_logs": "must not persist"})
    repo.set_remediation(incident["id"], "PREVIEW", preview)
    repo.set_remediation(incident["id"], "PREVIEW", preview)
    assert repo.get(incident["id"])["remediation"] == preview
    repo.set_containment(incident["id"], "APPLIED_UNVERIFIED")
    repo.set_containment(incident["id"], "APPLIED_UNVERIFIED")
    assert repo.get(incident["id"])["status"] == "APPLIED_UNVERIFIED"
    with pytest.raises(ValueError, match="unsupported containment status"):
        repo.set_containment(incident["id"], "ISOLATED_VERIFIED")
    with pytest.raises(ValueError, match="unsupported containment status"):
        repo.set_containment(incident["id"], "RELEASED_VERIFIED")


def test_completed_release_only_accepts_retry_of_the_saved_decision():
    repo, incident, release = _isolated_verified_repo()
    repo.set_release_decision(incident["id"], release)

    repo.complete_release(incident["id"], release)
    repo.complete_release(incident["id"], release)

    different_decision = {**release, "actor": "different-operator"}
    repo.set_release_decision(incident["id"], release)
    with pytest.raises(ValueError, match="release approval"):
        repo.set_release_decision(incident["id"], different_decision)
    with pytest.raises(ValueError, match="incident state changed"):
        repo.complete_release(incident["id"], different_decision)
    stored = repo.get(incident["id"])
    assert stored["status"] == "RELEASED_UNVERIFIED"
    assert stored["release_approval"] == release


@pytest.mark.parametrize("same_decision", [False, True])
def test_concurrent_release_decisions_compare_and_set(monkeypatch, same_decision):
    repo, incident, release = _isolated_verified_repo()
    second = release if same_decision else {**release, "actor": "operator-2"}
    barrier = Barrier(2)
    get = repo.get

    def synchronized_get(incident_id):
        result = get(incident_id)
        barrier.wait(timeout=5)
        return result

    monkeypatch.setattr(repo, "get", synchronized_get)
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [
            workers.submit(repo.set_release_decision, incident["id"], decision)
            for decision in (release, second)
        ]
        errors = []
        for future in futures:
            try:
                future.result(timeout=10)
            except ValueError as error:
                errors.append(error)

    monkeypatch.setattr(repo, "get", get)
    assert len(errors) == (0 if same_decision else 1)
    assert repo.get(incident["id"])["release_approval"] in (release, second)


@pytest.mark.parametrize("decision_kind", ["approve", "reject"])
@pytest.mark.parametrize("same_decision", [False, True])
def test_concurrent_decisions_compare_and_set_and_allow_identical_retry(monkeypatch, decision_kind, same_decision):
    repo, incident, first_decision = _approval_ready_repo()
    first_decision["decision"] = decision_kind
    second_decision = first_decision if same_decision else {**first_decision, "actor": "operator-2"}
    barrier = Barrier(2)
    get = repo.get

    def synchronized_get(incident_id):
        result = get(incident_id)
        barrier.wait(timeout=5)
        return result

    monkeypatch.setattr(repo, "get", synchronized_get)
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [
            workers.submit(repo.set_decision, incident["id"], decision)
            for decision in (first_decision, second_decision)
        ]
        errors = []
        for future in futures:
            try:
                future.result(timeout=10)
            except ValueError as error:
                errors.append(error)

    monkeypatch.setattr(repo, "get", get)
    assert len(errors) == (0 if same_decision else 1)
    stored = repo.get(incident["id"])
    assert stored["status"] == ("APPROVED" if decision_kind == "approve" else "REJECTED")
    assert stored["approval"] in (first_decision, second_decision)


def test_concurrent_containment_updates_do_not_overwrite_first_result(monkeypatch):
    repo, incident, decision = _approval_ready_repo()
    repo.set_decision(incident["id"], decision)
    barrier = Barrier(2)
    get = repo.get

    def synchronized_get(incident_id):
        result = get(incident_id)
        barrier.wait(timeout=5)
        return result

    monkeypatch.setattr(repo, "get", synchronized_get)
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [
            workers.submit(repo.set_containment, incident["id"], status)
            for status in ("APPLIED_UNVERIFIED", "FAILED")
        ]
        errors = []
        for future in futures:
            try:
                future.result(timeout=10)
            except ValueError as error:
                errors.append(error)

    monkeypatch.setattr(repo, "get", get)
    assert len(errors) == 1
    stored = repo.get(incident["id"])
    assert stored["status"] in {"APPLIED_UNVERIFIED", "FAILED"}
    assert stored["containment_status"] == stored["status"]


def test_repository_migrates_existing_incident_database(tmp_path):
    database = tmp_path / "incidents.sqlite"
    with sqlite3.connect(database) as connection:
        connection.execute("""CREATE TABLE incidents (
            id TEXT PRIMARY KEY, dedup_key TEXT NOT NULL, created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL, occurrence_count INTEGER NOT NULL, source TEXT NOT NULL,
            event_json TEXT NOT NULL, target_json TEXT NOT NULL, status TEXT NOT NULL,
            evidence_json TEXT, rca_json TEXT, approval_json TEXT,
            containment_status TEXT NOT NULL DEFAULT 'NOT_REQUESTED'
        )""")
        connection.execute(
            "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "legacy-id", "legacy alice@example.com", "2026-12-07T00:00:00Z", "2026-12-07T00:00:00Z",
                1, "falco", json.dumps({
                    "uuid": "alice@example.com", "source": "syscall", "provenance": "falco",
                    "rule": "credential access by alice@example.com", "priority": "Warning",
                    "output_sha256": "a" * 64,
                }), _target().model_dump_json(), "NEW", None, json.dumps({
                    "summary": "credential activity by alice@example.com",
                    "severity": "medium", "confidence": 0.5,
                    "findings": ["Observed alice@example.com"], "evidence_refs": [],
                    "uncertainty": [], "recommended_action": "observe",
                }), None, "NOT_REQUESTED",
            ),
        )

    repo = IncidentRepository(database)
    incident, _ = repo.accept(_alert(), _target())
    assert incident["remediation"] is None
    assert incident["verification"] is None
    legacy = repo.get("legacy-id")
    assert legacy["event"]["rule"] == "credential access by [REDACTED_EMAIL]"
    assert "uuid" not in legacy["event"]
    assert "alice@example.com" not in json.dumps(legacy["rca"])
    with repo._connection() as connection:
        dedup_key, event_json = connection.execute(
            "SELECT dedup_key, event_json FROM incidents WHERE id='legacy-id'"
        ).fetchone()
    assert "alice@example.com" not in dedup_key + event_json


def test_rejects_mismatched_approval_uid_and_expired_approval():
    repo = IncidentRepository(":memory:")
    incident, _ = repo.accept(_alert(), _target())
    digest = "b" * 64
    repo.set_evidence(
        incident["id"], _evidence({**incident["target"], "resource_version": "12"}, digest, "v1")
    )
    repo.set_rca(
        incident["id"],
        {"summary": "canary event", "severity": "low", "confidence": 0.9, "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "observe"},
    )
    decision = {
        "decision": "approve",
        "actor": "operator-1",
        "incident_id": incident["id"],
        "pod_uid": str(UUID("9f7765d7-f6e8-44aa-9617-c3a87d8cd912")),
        "resource_version": "12",
        "evidence_sha256": digest,
        "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
    }
    with pytest.raises(ValueError, match="Pod UID"):
        repo.set_decision(incident["id"], decision)

    decision["pod_uid"] = str(_target().uid)
    decision["expires_at"] = (datetime.now(timezone.utc) + timedelta(minutes=6)).isoformat()
    with pytest.raises(ValueError, match="five minutes"):
        repo.set_decision(incident["id"], decision)

    decision["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with pytest.raises(ValueError, match="expired"):
        repo.set_decision(incident["id"], decision)
