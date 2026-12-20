from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .strict_json import loads_unique

REPORT_LIMIT = 8 * 1024 * 1024
SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def summarize_trivy_report(
    raw: bytes, image_digest: str, *, runtime_image_ids: list[str] | None = None
) -> dict[str, Any]:
    if not _DIGEST.fullmatch(image_digest):
        raise ValueError("expected an exact sha256 image digest")
    if not raw or len(raw) > REPORT_LIMIT:
        raise ValueError("Trivy report is empty or exceeds the size limit")
    report = loads_unique(raw)
    if not isinstance(report, dict) or report.get("ArtifactType") != "container_image":
        raise ValueError("report is not a Trivy container image scan")
    metadata = report.get("Metadata")
    repo_digests = metadata.get("RepoDigests") if isinstance(metadata, dict) else None
    repo_digest_match = isinstance(repo_digests, list) and any(
        isinstance(reference, str) and reference.endswith("@" + image_digest)
        for reference in repo_digests
    )
    if not repo_digest_match and metadata.get("ImageID") != image_digest:
        raise ValueError("Trivy report does not match the supplied image digest")
    aliases = runtime_image_ids or []
    if (not isinstance(aliases, list)
            or any(not isinstance(alias, str) or not _DIGEST.fullmatch(alias) for alias in aliases)
            or len(set(aliases)) != len(aliases)):
        raise ValueError("runtime image IDs must be unique exact sha256 digests")
    if any(alias != metadata.get("ImageID") for alias in aliases):
        raise ValueError("runtime image ID does not match Trivy's scanned image ID")
    results = report.get("Results")
    if not isinstance(results, list) or not results:
        raise ValueError("Trivy report has no scanned result entries")
    counts = {severity: 0 for severity in sorted(SEVERITIES)}
    for result in results:
        if (not isinstance(result, dict)
                or not isinstance(result.get("Target"), str) or not result["Target"].strip()
                or not isinstance(result.get("Type"), str) or not result["Type"].strip()):
            raise ValueError("Trivy result entry is invalid")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            raise ValueError("Trivy vulnerability list is invalid")
        for vulnerability in vulnerabilities:
            severity = vulnerability.get("Severity") if isinstance(vulnerability, dict) else None
            if not isinstance(severity, str) or severity not in SEVERITIES:
                raise ValueError("Trivy vulnerability severity is invalid")
            counts[severity] += 1
    summary = {
        "schema_version": 1,
        "source": "trivy",
        "image_digest": image_digest,
        "source_report_sha256": hashlib.sha256(raw).hexdigest(),
        "vulnerabilities_by_severity": {key: value for key, value in counts.items() if value},
    }
    if aliases:
        summary["runtime_image_ids"] = aliases
    return summary


def configmap_manifest(summary: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(summary, dict):
        raise ValueError("Trivy summary does not match the QuantumShield schema")
    counts = summary.get("vulnerabilities_by_severity")
    allowed_keys = {"schema_version", "source", "image_digest", "source_report_sha256",
                    "vulnerabilities_by_severity", "runtime_image_ids"}
    aliases = summary.get("runtime_image_ids", [])
    if (set(summary) - allowed_keys
            or not {"schema_version", "source", "image_digest", "source_report_sha256",
                    "vulnerabilities_by_severity"}.issubset(summary)
            or not isinstance(summary.get("schema_version"), int) or isinstance(summary.get("schema_version"), bool)
            or summary.get("schema_version") != 1 or summary.get("source") != "trivy"
            or not _DIGEST.fullmatch(str(summary.get("image_digest", "")))
            or not re.fullmatch(r"[0-9a-f]{64}", str(summary.get("source_report_sha256", "")))
            or not isinstance(counts, dict)
            or any(key not in SEVERITIES or not isinstance(value, int) or isinstance(value, bool) or value <= 0
                   for key, value in counts.items())
            or not isinstance(aliases, list)
            or any(not isinstance(alias, str) or not _DIGEST.fullmatch(alias) for alias in aliases)
            or len(set(aliases)) != len(aliases)):
        raise ValueError("Trivy summary does not match the QuantumShield schema")
    summary_json = json.dumps(summary, sort_keys=True, separators=(",", ":"))
    if len(summary_json.encode("utf-8")) > 16 * 1024:
        raise ValueError("Trivy summary exceeds the ConfigMap data limit")
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "qshield-trivy-report",
            "namespace": "security-ops",
            "labels": {"app": "trivy-mcp", "quantumshield.io/source": "trivy-report"},
        },
        "data": {"trivy-summary.json": summary_json},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Render a bounded Trivy summary ConfigMap for QuantumShield.")
    parser.add_argument("--report", required=True, type=Path, help="Trivy JSON report generated for the image")
    parser.add_argument("--image-digest", help="exact sha256 digest from the image RepoDigest")
    parser.add_argument("--runtime-image-id", help="exact sha256 image ID reported by local Kubernetes")
    parser.add_argument("--output", required=True, type=Path, help="output JSON manifest path")
    args = parser.parse_args()
    try:
        report_path = args.report.resolve(strict=True)
        output_path = args.output.resolve()
        if report_path == output_path:
            raise ValueError("output path must not overwrite the source Trivy report")
        if report_path.stat().st_size > REPORT_LIMIT:
            raise ValueError("Trivy report exceeds the size limit")
        raw = report_path.read_bytes()
        if not args.image_digest and not args.runtime_image_id:
            raise ValueError("--image-digest or --runtime-image-id is required")
        if args.runtime_image_id and not _DIGEST.fullmatch(args.runtime_image_id):
            raise ValueError("--runtime-image-id must be an exact sha256 digest")
        aliases = [args.runtime_image_id] if args.image_digest and args.runtime_image_id else []
        effective_digest = args.image_digest or args.runtime_image_id
        summary = summarize_trivy_report(raw, effective_digest, runtime_image_ids=aliases)
        manifest = configmap_manifest(summary)
        output_path.write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(f"Rendered bounded Trivy ConfigMap for {summary['image_digest']}: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
