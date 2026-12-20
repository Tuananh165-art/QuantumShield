"""Create bounded evidence for a local PQC TLS handshake comparison."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

MAX_OPENSSL_OUTPUT_BYTES = 65_536
HYBRID_GROUP = "X25519MLKEM768"
CLASSICAL_GROUP = "X25519"
CLASSICAL_FAILURE = re.compile(
    r"alert handshake failure|tlsv1 alert.*handshake failure|no suitable key share",
    re.IGNORECASE,
)


def _read_output(path: Path) -> tuple[bytes, str]:
    with path.open("rb") as source:
        raw = source.read(MAX_OPENSSL_OUTPUT_BYTES + 1)
    if not raw or len(raw) > MAX_OPENSSL_OUTPUT_BYTES:
        raise ValueError("OpenSSL output must be non-empty and at most 65536 bytes")
    return raw, raw.decode("utf-8", errors="strict")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _utc_timestamp(value: str | None) -> str:
    if value is None:
        instant = datetime.now(timezone.utc)
    else:
        try:
            instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError("Timestamp must be ISO-8601 with a UTC offset") from error
        if instant.tzinfo is None or instant.utcoffset().total_seconds() != 0:
            raise ValueError("Timestamp must use UTC")
    return instant.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_pqc_handshake_evidence(
    source_revision: str,
    image_archive: str | Path,
    hybrid_output: str | Path,
    classical_output: str | Path,
    *,
    observed_at_utc: str | None = None,
) -> dict[str, object]:
    if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        raise ValueError("Expected a full lowercase Git commit SHA")
    archive = Path(image_archive)
    if not archive.is_file() or archive.stat().st_size == 0:
        raise ValueError("Expected a non-empty saved image archive")
    hybrid_bytes, hybrid_text = _read_output(Path(hybrid_output))
    classical_bytes, classical_text = _read_output(Path(classical_output))
    if "Verification: OK" not in hybrid_text or not re.search(
        rf"Negotiated TLS1\.3 group:\s*{re.escape(HYBRID_GROUP)}(?:\s|$)", hybrid_text
    ):
        raise ValueError("Hybrid output lacks verified X25519MLKEM768 negotiation")
    if re.search(r"Negotiated TLS1\.3 group:", classical_text) or not CLASSICAL_FAILURE.search(classical_text):
        raise ValueError("Classical-only output lacks a distinguishable handshake rejection")

    return {
        "schema": "quantumshield.pqc-handshake-evidence.v1",
        "scope": "ci_local_container",
        "status": "PASS",
        "component": "nginx-pqc-gateway",
        "source_revision": source_revision,
        "image_archive_sha256": _sha256_file(archive),
        "observed_at_utc": _utc_timestamp(observed_at_utc),
        "protocol": "TLSv1.3",
        "hostname": "localhost",
        "certificate_chain_verified": True,
        "hybrid_group": HYBRID_GROUP,
        "hybrid_output_sha256": hashlib.sha256(hybrid_bytes).hexdigest(),
        "classical_group": CLASSICAL_GROUP,
        "classical_only_rejected": True,
        "classical_output_sha256": hashlib.sha256(classical_bytes).hexdigest(),
        "runtime_deployment_verified": False,
    }


def write_report(path: str | Path, report: dict[str, object]) -> None:
    output = Path(path)
    if not output.parent.is_dir():
        raise ValueError("Report parent directory must already exist")
    if output.exists():
        raise FileExistsError("Refusing to overwrite PQC handshake evidence")
    data = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(prefix=".pqc-evidence-", dir=output.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(data)
            destination.flush()
            os.fsync(destination.fileno())
        try:
            os.link(temporary, output)
        except FileExistsError as error:
            raise FileExistsError("Refusing to overwrite PQC handshake evidence") from error
    finally:
        temporary.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--image-archive", required=True, type=Path)
    parser.add_argument("--hybrid-output", required=True, type=Path)
    parser.add_argument("--classical-output", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = build_pqc_handshake_evidence(
        args.revision, args.image_archive, args.hybrid_output, args.classical_output
    )
    write_report(args.output, report)


if __name__ == "__main__":
    main()
