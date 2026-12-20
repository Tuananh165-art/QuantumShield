import re
from pathlib import Path

from qshield.strict_json import loads_unique

from .transport import serve

REPORT_FILE = Path("/var/run/qshield/trivy-summary.json")
REPORT_LIMIT = 16 * 1024


def read_image_scan(image_digest: str) -> dict[str, object]:
    """Return counts from a bounded local Trivy summary for an exact image digest."""
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_digest):
        raise ValueError("expected an exact sha256 image digest")
    with REPORT_FILE.open("rb") as handle:
        raw = handle.read(REPORT_LIMIT + 1)
    if len(raw) > REPORT_LIMIT:
        raise ValueError("Trivy report exceeds size limit")
    report = loads_unique(raw)
    required = {"schema_version", "source", "image_digest", "source_report_sha256", "vulnerabilities_by_severity"}
    allowed = required | {"runtime_image_ids"}
    counts = report.get("vulnerabilities_by_severity") if isinstance(report, dict) else None
    source_report_sha256 = report.get("source_report_sha256") if isinstance(report, dict) else None
    aliases = report.get("runtime_image_ids", []) if isinstance(report, dict) else None
    if (not isinstance(report, dict) or not required.issubset(report) or set(report) - allowed
            or not isinstance(report.get("schema_version"), int) or isinstance(report.get("schema_version"), bool)
            or report.get("schema_version") != 1
            or report.get("source") != "trivy"
            or not (report.get("image_digest") == image_digest
                    or isinstance(aliases, list) and image_digest in aliases)
            or not isinstance(aliases, list)
            or any(not isinstance(alias, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", alias)
                   for alias in aliases)
            or len(set(aliases)) != len(aliases)
            or not isinstance(source_report_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", source_report_sha256)
            or not isinstance(counts, dict)
            or any(key not in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
                   or not isinstance(value, int) or isinstance(value, bool) or value <= 0
                   for key, value in counts.items())):
        raise ValueError("summary does not match the supplied Trivy image digest")
    result = {
        "image_digest": image_digest,
        "source_report_sha256": source_report_sha256,
        "vulnerabilities_by_severity": counts,
        "provenance": "local_report",
    }
    if image_digest != report["image_digest"]:
        result["scan_image_digest"] = report["image_digest"]
    return result


if __name__ == "__main__":
    serve("trivy-mcp", 8004, read_image_scan)
