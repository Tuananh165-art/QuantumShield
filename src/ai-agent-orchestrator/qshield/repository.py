from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Iterator
from uuid import uuid4

from .contracts import ApprovalDecision, FalcoAlert, IsolationProbeReport, PodTarget
from .evidence import is_verified_receipt_for_target
from .mcp.approval import ReleaseDecision
from .privacy import redact


def secure_sqlite_file_permissions(path: str | Path) -> None:
    if os.name != "posix" or str(path) == ":memory:":
        return
    no_follow = getattr(os, "O_NOFOLLOW", None)
    if no_follow is None:
        raise RuntimeError("SQLite paths require POSIX O_NOFOLLOW support")
    for suffix in ("", "-wal", "-shm"):
        database_file = Path(f"{path}{suffix}")
        flags = os.O_RDONLY | no_follow
        if not suffix:
            flags = os.O_CREAT | os.O_RDWR | no_follow
        try:
            descriptor = os.open(database_file, flags, 0o600)
        except FileNotFoundError:
            if not suffix:
                raise
            continue
        try:
            file_stat = os.fstat(descriptor)
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
                raise RuntimeError("SQLite database and journals must be regular, private files")
            os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)


class IncidentRepository:
    def __init__(self, path: str | Path):
        self._memory_connection: sqlite3.Connection | None = None
        if str(path) == ":memory:":
            self.path = ":memory:"
            self._memory_connection = sqlite3.connect(":memory:", timeout=5, check_same_thread=False)
        else:
            db_path = Path(path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self.path = str(db_path)
            secure_sqlite_file_permissions(self.path)
        self._lock = RLock()
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    dedup_key TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    evidence_json TEXT,
                    rca_json TEXT,
                    approval_json TEXT,
                    release_json TEXT,
                    release_status TEXT NOT NULL DEFAULT 'NOT_REQUESTED',
                    containment_status TEXT NOT NULL DEFAULT 'NOT_REQUESTED',
                    remediation_json TEXT,
                    verification_json TEXT
                )"""
            )
            columns = {row[1] for row in connection.execute("PRAGMA table_info(incidents)")}
            if "remediation_json" not in columns:
                connection.execute("ALTER TABLE incidents ADD COLUMN remediation_json TEXT")
            if "verification_json" not in columns:
                connection.execute("ALTER TABLE incidents ADD COLUMN verification_json TEXT")
            if "release_json" not in columns:
                connection.execute("ALTER TABLE incidents ADD COLUMN release_json TEXT")
            if "release_status" not in columns:
                connection.execute("ALTER TABLE incidents ADD COLUMN release_status TEXT NOT NULL DEFAULT 'NOT_REQUESTED'")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_last_seen ON incidents(last_seen_at DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_with_verified_evidence ON incidents(id) WHERE evidence_json IS NOT NULL"
            )
            if connection.execute("PRAGMA user_version").fetchone()[0] < 1:
                self._redact_legacy_events(connection)
                connection.execute("PRAGMA user_version = 1")
            if connection.execute("PRAGMA user_version").fetchone()[0] < 2:
                self._rekey_dedup_by_provenance(connection)
                connection.execute("PRAGMA user_version = 2")
        secure_sqlite_file_permissions(self.path)

    def accept(self, alert: FalcoAlert, target: PodTarget, *, now: datetime | None = None) -> tuple[dict[str, Any], bool]:
        observed = _utc(now or datetime.now(timezone.utc))
        stamp = observed.isoformat().replace("+00:00", "Z")
        cutoff = (observed - timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
        safe_rule = redact(alert.rule)
        dedup_key = _dedup_key(safe_rule, target, alert.provenance)
        event = {
            "source": alert.source,
            "provenance": alert.provenance,
            "rule": safe_rule,
            "priority": alert.priority,
            "output_sha256": hashlib.sha256(alert.output.encode("utf-8")).hexdigest(),
        }
        event_json = json.dumps(event, sort_keys=True, separators=(",", ":"))
        target_json = target.model_dump_json()

        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT id FROM incidents WHERE dedup_key=? AND last_seen_at>=? ORDER BY last_seen_at DESC LIMIT 1",
                (dedup_key, cutoff),
            ).fetchone()
            if row:
                connection.execute(
                    "UPDATE incidents SET last_seen_at=?, occurrence_count=occurrence_count+1 WHERE id=?",
                    (stamp, row[0]),
                )
                incident = self.get(row[0], connection=connection)
                return incident, False

            incident_id = str(uuid4())
            connection.execute(
                """INSERT INTO incidents
                   (id,dedup_key,created_at,last_seen_at,occurrence_count,source,event_json,target_json,status)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    incident_id,
                    dedup_key,
                    stamp,
                    stamp,
                    1,
                    alert.provenance,
                    event_json,
                    target_json,
                    "NEW" if alert.actionable else "IGNORED_LOW_PRIORITY",
                ),
            )
            return self.get(incident_id, connection=connection), True

    @staticmethod
    def _redact_legacy_events(connection: sqlite3.Connection) -> None:
        rows = connection.execute("SELECT id, event_json, target_json, rca_json FROM incidents").fetchall()
        for row in rows:
            event = json.loads(row["event_json"])
            target = PodTarget.model_validate(json.loads(row["target_json"]))
            if not isinstance(event, dict) or not isinstance(event.get("rule"), str):
                raise ValueError("cannot sanitize legacy incident event")
            safe_rule = redact(event["rule"])
            safe_event = {
                "source": event["source"],
                "provenance": event.get("provenance", "falco"),
                "rule": safe_rule,
                "priority": event["priority"],
                "output_sha256": event["output_sha256"],
            }
            rca_json = row["rca_json"]
            if rca_json:
                rca_json = json.dumps(_redact_json_strings(json.loads(rca_json)), sort_keys=True, separators=(",", ":"))
            connection.execute(
                "UPDATE incidents SET dedup_key=?, event_json=?, rca_json=? WHERE id=?",
                (_dedup_key(safe_rule, target, safe_event["provenance"]), json.dumps(safe_event, sort_keys=True, separators=(",", ":")), rca_json, row["id"]),
            )

    @staticmethod
    def _rekey_dedup_by_provenance(connection: sqlite3.Connection) -> None:
        rows = connection.execute("SELECT id, event_json, target_json FROM incidents").fetchall()
        for row in rows:
            event = json.loads(row["event_json"])
            target = PodTarget.model_validate(json.loads(row["target_json"]))
            provenance = event.get("provenance", "falco")
            if provenance not in {"falco", "synthetic_replay", "local_canary"} or not isinstance(event.get("rule"), str):
                raise ValueError("cannot migrate incident dedup provenance")
            connection.execute(
                "UPDATE incidents SET dedup_key=? WHERE id=?",
                (_dedup_key(event["rule"], target, provenance), row["id"]),
            )

    def get(self, incident_id: str, *, connection: sqlite3.Connection | None = None) -> dict[str, Any] | None:
        if connection is not None:
            row = connection.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        else:
            with self._connection() as conn:
                row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return _row_to_incident(row) if row else None

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("incident list limit must be between 1 and 500")
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_row_to_incident(row) for row in rows]

    def count_verified_evidence(self) -> int:
        with self._lock, self._connection() as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM incidents WHERE evidence_json IS NOT NULL"
            ).fetchone()
        return int(row[0])

    def pending_new(
        self, limit: int = 100, *, after: tuple[str, str] | None = None
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("pending incident limit must be between 1 and 500")
        with self._connection() as connection:
            if after is None:
                rows = connection.execute(
                    "SELECT * FROM incidents WHERE status='NEW' ORDER BY created_at, id LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM incidents WHERE status='NEW' AND (created_at,id)>(?,?) "
                    "ORDER BY created_at, id LIMIT ?",
                    (*after, limit),
                ).fetchall()
        return [_row_to_incident(row) for row in rows]

    def set_evidence(self, incident_id: str, evidence: dict[str, Any]) -> None:
        if not isinstance(evidence, dict):
            raise ValueError("only verified evidence with a valid signed receipt can be recorded")
        incident = self.get(incident_id)
        manifest = evidence.get("manifest")
        manifest_target = manifest.get("target") if isinstance(manifest, dict) else None
        if (
            not incident
            or not isinstance(manifest_target, dict)
            or not _same_target(incident["target"], manifest_target)
            or not manifest_target.get("resource_version")
            or not is_verified_receipt_for_target(evidence, manifest_target)
        ):
            raise ValueError("verified evidence receipt or target does not match the incident")
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET evidence_json=?, target_json=?, status='EVIDENCE_VERIFIED' WHERE id=? AND status='NEW'",
                (json.dumps(evidence, sort_keys=True), json.dumps(manifest_target, sort_keys=True), incident_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("incident state changed before evidence could be recorded")

    def set_evidence_result(
        self, incident_id: str, evidence: dict[str, Any], rca: dict[str, Any] | None
    ) -> None:
        if not isinstance(evidence, dict):
            raise ValueError("only verified evidence with a valid signed receipt can be recorded")
        incident = self.get(incident_id)
        manifest = evidence.get("manifest")
        manifest_target = manifest.get("target") if isinstance(manifest, dict) else None
        if (
            not incident
            or not isinstance(manifest_target, dict)
            or not _same_target(incident["target"], manifest_target)
            or not manifest_target.get("resource_version")
            or not is_verified_receipt_for_target(evidence, manifest_target)
        ):
            raise ValueError("verified evidence receipt or target does not match the incident")
        if rca is not None and not isinstance(rca, dict):
            raise ValueError("RCA must be an object")
        status = "NEEDS_APPROVAL" if rca else "WORKFLOW_FAILED"
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET evidence_json=?, target_json=?, rca_json=?, status=? "
                "WHERE id=? AND status='NEW'",
                (
                    json.dumps(evidence, sort_keys=True),
                    json.dumps(manifest_target, sort_keys=True),
                    json.dumps(rca, sort_keys=True) if rca else None,
                    status,
                    incident_id,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("incident state changed before workflow result could be recorded")

    def set_rca(self, incident_id: str, rca: dict[str, Any]) -> None:
        incident = self.get(incident_id)
        if not incident or incident["status"] != "EVIDENCE_VERIFIED":
            raise ValueError("RCA requires verified evidence")
        self._update(incident_id, "rca_json=?, status='NEEDS_APPROVAL'", (json.dumps(rca, sort_keys=True),))

    def set_decision(self, incident_id: str, decision: dict[str, Any]) -> None:
        incident = self.get(incident_id)
        if not incident or not incident["evidence"]:
            raise ValueError("approval requires verified evidence and a completed RCA")
        decision = ApprovalDecision.model_validate(decision).model_dump(mode="json")
        if incident["status"] == "WORKFLOW_FAILED" and incident["approval"] == decision:
            next_status = "APPROVED" if decision["decision"] == "approve" else "REJECTED"
            encoded = json.dumps(decision, sort_keys=True)
            with self._lock, self._connection() as connection:
                cursor = connection.execute(
                    "UPDATE incidents SET status=? WHERE id=? AND status='WORKFLOW_FAILED' AND approval_json=?",
                    (next_status, incident_id, encoded),
                )
                if cursor.rowcount != 1:
                    raise ValueError("incident state changed before workflow retry")
            return
        if incident["status"] in {"APPROVED", "APPLIED_UNVERIFIED", "ISOLATED_VERIFIED", "REJECTED"} and incident["approval"] == decision:
            return
        if incident["status"] != "NEEDS_APPROVAL":
            raise ValueError("approval requires verified evidence and a completed RCA")
        target_uid = incident["target"]["uid"]
        if str(decision.get("pod_uid")) != str(target_uid):
            raise ValueError("approval Pod UID does not match the incident target")
        if decision.get("resource_version") != incident["target"].get("resource_version"):
            raise ValueError("approval resourceVersion does not match the collected target")
        if decision.get("evidence_sha256") != incident["evidence"].get("archive_sha256"):
            raise ValueError("approval evidence digest does not match the incident")
        if decision.get("incident_id") != incident_id or decision.get("action") != "isolate_pod_network":
            raise ValueError("approval is not bound to this incident and action")
        expiry = _utc(datetime.fromisoformat(decision["expires_at"].replace("Z", "+00:00")))
        if expiry <= datetime.now(timezone.utc):
            raise ValueError("approval decision is expired")
        next_status = "APPROVED" if decision["decision"] == "approve" else "REJECTED"
        encoded = json.dumps(decision, sort_keys=True)
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET approval_json=?, status=? WHERE id=? AND status='NEEDS_APPROVAL'",
                (encoded, next_status, incident_id),
            )
            if cursor.rowcount != 1:
                current = connection.execute(
                    "SELECT status, approval_json FROM incidents WHERE id=?", (incident_id,)
                ).fetchone()
                if current and current["status"] in {"APPROVED", "APPLIED_UNVERIFIED", "ISOLATED_VERIFIED", "REJECTED", "WORKFLOW_FAILED"} and current["approval_json"] == encoded:
                    return
                raise ValueError("incident state changed before approval could be recorded")

    def set_containment(self, incident_id: str, status: str) -> None:
        if status not in {"APPLIED_UNVERIFIED", "FAILED"}:
            raise ValueError("unsupported containment status")
        incident = self.get(incident_id)
        if incident and incident["status"] == status and incident["containment_status"] == status:
            return
        if not incident or incident["status"] not in {"APPROVED", "WORKFLOW_FAILED"}:
            raise ValueError("containment requires an approved incident")
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET containment_status=?, status=? WHERE id=? AND status IN ('APPROVED','WORKFLOW_FAILED')",
                (status, status, incident_id),
            )
            if cursor.rowcount != 1:
                current = connection.execute(
                    "SELECT status, containment_status FROM incidents WHERE id=?", (incident_id,)
                ).fetchone()
                if current and current["status"] == status and current["containment_status"] == status:
                    return
                raise ValueError("incident state changed before containment could be recorded")

    def set_release_decision(self, incident_id: str, decision: dict[str, Any]) -> None:
        decision = ReleaseDecision.model_validate(decision)
        encoded = json.dumps(decision.model_dump(mode="json"), sort_keys=True)
        incident = self.get(incident_id)
        if (
            incident
            and incident["status"] == "RELEASED_UNVERIFIED"
            and incident["release_status"] == "RELEASED_UNVERIFIED"
            and incident["release_approval"] == decision.model_dump(mode="json")
        ):
            return
        if (
            not incident
            or incident["status"] != "ISOLATED_VERIFIED"
            or str(decision.pod_uid) != incident["target"]["uid"]
            or decision.incident_id != incident_id
            or decision.evidence_sha256 != (incident["evidence"] or {}).get("archive_sha256")
            or decision.action != "release_pod_isolation"
            or decision.decision != "approve"
            or _utc(datetime.fromisoformat(decision.expires_at.replace("Z", "+00:00"))) <= datetime.now(timezone.utc)
        ):
            raise ValueError("release approval does not match a verified isolated incident")
        previous_release_json = (
            json.dumps(incident["release_approval"], sort_keys=True)
            if incident["release_approval"] is not None else None
        )
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET release_json=?, release_status='PENDING' WHERE id=? AND status='ISOLATED_VERIFIED' AND release_status=? AND release_json IS ?",
                (encoded, incident_id, incident["release_status"], previous_release_json),
            )
            if cursor.rowcount != 1:
                current = connection.execute(
                    "SELECT status, release_json, release_status FROM incidents WHERE id=?", (incident_id,)
                ).fetchone()
                if (
                    current
                    and current["status"] == "RELEASED_UNVERIFIED"
                    and current["release_status"] == "RELEASED_UNVERIFIED"
                    and current["release_json"] == encoded
                ):
                    return
                if current and current["status"] == "ISOLATED_VERIFIED" and current["release_json"] == encoded and current["release_status"] == "PENDING":
                    return
                raise ValueError("incident state changed before release approval could be recorded")

    def complete_release(self, incident_id: str, decision: dict[str, Any]) -> None:
        encoded = json.dumps(ReleaseDecision.model_validate(decision).model_dump(mode="json"), sort_keys=True)
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET status='RELEASED_UNVERIFIED', release_status='RELEASED_UNVERIFIED' WHERE id=? AND status='ISOLATED_VERIFIED' AND release_status='PENDING' AND release_json=?",
                (incident_id, encoded),
            )
            if cursor.rowcount != 1:
                current = connection.execute(
                    "SELECT status, release_json, release_status FROM incidents WHERE id=?", (incident_id,)
                ).fetchone()
                if (
                    current
                    and current["status"] == "RELEASED_UNVERIFIED"
                    and current["release_status"] == "RELEASED_UNVERIFIED"
                    and current["release_json"] == encoded
                ):
                    return
                raise ValueError("incident state changed before release could be recorded")

    def record_probe_verification(self, incident_id: str, report: IsolationProbeReport, *, actor: str) -> bool:
        report = IsolationProbeReport.model_validate(report)
        if not actor or len(actor) > 128:
            raise ValueError("probe verification actor is invalid")
        now = datetime.now(timezone.utc)
        if (report.observed_at.tzinfo is None or report.observed_at < now - timedelta(minutes=10)
                or report.observed_at > now + timedelta(seconds=30)):
            raise ValueError("probe report is stale or has no valid timezone")
        incident = self.get(incident_id)
        if not incident:
            raise KeyError("incident not found")
        target = incident["target"]
        approval = incident["approval"] or {}
        if (str(report.incident_id) != incident_id
                or report.source_pod_uid in {report.pod_uid, report.sibling_pod_uid}
                or report.sibling_pod_uid == report.pod_uid
                or not _same_target(target, {
                    "cluster": report.cluster, "namespace": report.namespace,
                    "name": report.pod_name, "uid": str(report.pod_uid),
                })
                or approval.get("decision") != "approve"
                or approval.get("action") != "isolate_pod_network"
                or str(approval.get("pod_uid")) != str(report.pod_uid)
                or approval.get("evidence_sha256") != (incident["evidence"] or {}).get("archive_sha256")):
            raise ValueError("probe report does not match the approved incident target")
        attestation = {"actor": actor, "report": report.model_dump(mode="json")}
        encoded = json.dumps(attestation, sort_keys=True, separators=(",", ":"))
        if incident["status"] == "ISOLATED_VERIFIED" and incident["verification"] == attestation:
            return False
        if incident["status"] != "APPLIED_UNVERIFIED" or incident["containment_status"] != "APPLIED_UNVERIFIED":
            raise ValueError("probe verification requires applied, unverified containment")
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET verification_json=?, containment_status='ISOLATED_VERIFIED', status='ISOLATED_VERIFIED' "
                "WHERE id=? AND status='APPLIED_UNVERIFIED' AND containment_status='APPLIED_UNVERIFIED'",
                (encoded, incident_id),
            )
            if cursor.rowcount != 1:
                current = connection.execute(
                    "SELECT status, verification_json FROM incidents WHERE id=?", (incident_id,)
                ).fetchone()
                if current and current["status"] == "ISOLATED_VERIFIED" and current["verification_json"] == encoded:
                    return False
                raise ValueError("incident changed before probe verification could be recorded")
        return True

    def set_remediation(self, incident_id: str, status: str, preview: dict[str, Any]) -> None:
        if status == "PREVIEW":
            if (set(preview) != {"status", "provenance", "branch", "title"}
                    or preview.get("status") != "PREVIEW" or preview.get("provenance") != "local_mock"
                    or preview.get("branch") != f"remediation/{incident_id}"
                    or not isinstance(preview.get("title"), str) or not 1 <= len(preview["title"]) <= 200):
                raise ValueError("remediation preview is not bound to this incident")
        elif status == "FAILED" and preview == {}:
            preview = {"status": "FAILED"}
        else:
            raise ValueError("unsupported remediation preview status")
        encoded = json.dumps(preview, sort_keys=True, separators=(",", ":"))
        incident = self.get(incident_id)
        if not incident:
            raise KeyError("incident not found")
        if incident["remediation"] is not None:
            if incident["remediation"] == preview:
                return
            raise ValueError("remediation preview is already recorded")
        if incident["status"] not in {"APPROVED", "APPLIED_UNVERIFIED", "ISOLATED_VERIFIED"}:
            raise ValueError("remediation preview requires an approved containment")
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET remediation_json=? WHERE id=? AND remediation_json IS NULL AND status IN ('APPROVED','APPLIED_UNVERIFIED','ISOLATED_VERIFIED')",
                (encoded, incident_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("incident changed before remediation preview could be recorded")

    def set_workflow_failure(self, incident_id: str, status: str) -> None:
        if status not in {"EVIDENCE_FAILED", "WORKFLOW_FAILED"}:
            raise ValueError("unsupported workflow failure status")
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET status=? WHERE id=? AND status IN ('NEW','EVIDENCE_VERIFIED','NEEDS_APPROVAL','APPROVED','REJECTED')",
                (status, incident_id),
            )
            if cursor.rowcount != 1:
                current = connection.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
                if current and current["status"] == status:
                    return
                raise ValueError("incident state changed before workflow failure was recorded")

    def _update(self, incident_id: str, assignments: str, values: tuple[Any, ...]) -> None:
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                f"UPDATE incidents SET {assignments} WHERE id=?", (*values, incident_id)
            )
            if cursor.rowcount != 1:
                raise KeyError("incident not found")

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        memory_connection = self._memory_connection is not None
        if memory_connection:
            # All in-memory operations share one sqlite3.Connection across threads.
            # Serialize its use; RLock supports call sites that already hold _lock.
            self._lock.acquire()
        try:
            connection = self._memory_connection or sqlite3.connect(self.path, timeout=5, check_same_thread=False)
            connection.row_factory = sqlite3.Row
            try:
                yield connection
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        finally:
            if memory_connection:
                self._lock.release()
            elif 'connection' in locals():
                connection.close()


def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "last_seen_at": row["last_seen_at"],
        "occurrence_count": row["occurrence_count"],
        "source": row["source"],
        "event": json.loads(row["event_json"]),
        "target": json.loads(row["target_json"]),
        "status": row["status"],
        "evidence": json.loads(row["evidence_json"]) if row["evidence_json"] else None,
        "rca": json.loads(row["rca_json"]) if row["rca_json"] else None,
        "approval": json.loads(row["approval_json"]) if row["approval_json"] else None,
        "release_approval": json.loads(row["release_json"]) if row["release_json"] else None,
        "release_status": row["release_status"],
        "containment_status": row["containment_status"],
        "remediation": json.loads(row["remediation_json"]) if row["remediation_json"] else None,
        "verification": json.loads(row["verification_json"]) if row["verification_json"] else None,
    }


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("datetime must include a timezone")
    return value.astimezone(timezone.utc)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _same_target(expected: dict[str, Any], observed: dict[str, Any]) -> bool:
    return all(
        expected.get(key) == observed.get(key)
        for key in ("cluster", "namespace", "name", "uid")
    )


def _dedup_key(rule: str, target: PodTarget, provenance: str) -> str:
    material = json.dumps(
        [provenance, rule, target.cluster, target.namespace, str(target.uid)],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _redact_json_strings(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_redact_json_strings(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact_json_strings(item) for key, item in value.items()}
    return value
