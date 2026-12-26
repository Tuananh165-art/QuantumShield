import re
from typing import Literal
from uuid import UUID
from urllib.parse import urlparse

import httpx2

from ..strict_json import loads_unique
from .transport import serve

GITHUB_REPOSITORY = "Tuananh165-art/QuantumShield"
GITHUB_ACTIONS_RUNS_URL = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/actions/runs"
MAX_GITHUB_RESPONSE_BYTES = 1024 * 1024
RUN_STATUSES = {"queued", "in_progress", "completed", "waiting", "requested", "pending"}
RUN_CONCLUSIONS = {
    "success", "failure", "cancelled", "skipped", "timed_out", "action_required", "neutral", "stale",
    "startup_failure",
}


def preview_remediation_pr(incident_id: UUID, mode: Literal["mock"] = "mock") -> dict[str, object]:
    """Return a simulated remediation PR preview for an incident."""
    if mode != "mock":
        raise ValueError("GitHub supports local mock previews only")
    return {"status": "PREVIEW", "provenance": "local_mock", "branch": f"remediation/{incident_id}",
            "title": f"Review remediation for incident {incident_id}"}


def _safe_text(value: object, *, maximum: int) -> str:
    if not isinstance(value, str):
        raise ValueError("GitHub Actions response contains an invalid text field")
    cleaned = "".join(character for character in value if character >= " " and character != "\x7f").strip()
    if not cleaned or len(cleaned) > maximum:
        raise ValueError("GitHub Actions response contains an out-of-range text field")
    return cleaned


def read_commit_ci_runs(commit_sha: str) -> dict[str, object]:
    """Read workflow status for one full commit SHA from this fixed public repository."""
    if not isinstance(commit_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
        raise ValueError("commit_sha must be a full 40-character hexadecimal SHA")
    requested_sha = commit_sha.lower()
    response_bytes = bytearray()
    try:
        with httpx2.Client(timeout=httpx2.Timeout(10.0), follow_redirects=False) as client:
            with client.stream(
                "GET",
                GITHUB_ACTIONS_RUNS_URL,
                params={"head_sha": requested_sha, "per_page": 100},
                headers={
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "QuantumShield-read-only-ci-mcp",
                },
            ) as response:
                if response.status_code != 200:
                    raise RuntimeError("GitHub Actions API returned a non-success status")
                for chunk in response.iter_bytes():
                    if len(response_bytes) + len(chunk) > MAX_GITHUB_RESPONSE_BYTES:
                        raise RuntimeError("GitHub Actions response exceeded the size limit")
                    response_bytes.extend(chunk)
    except (ValueError, RuntimeError):
        raise
    except Exception:
        raise RuntimeError("GitHub Actions lookup failed") from None

    document = loads_unique(bytes(response_bytes))
    if not isinstance(document, dict):
        raise ValueError("GitHub Actions response is not an object")
    raw_runs = document.get("workflow_runs")
    total_count = document.get("total_count")
    if (not isinstance(raw_runs, list) or len(raw_runs) > 100
            or not isinstance(total_count, int) or isinstance(total_count, bool) or total_count < 0):
        raise ValueError("GitHub Actions response does not match the expected schema")

    runs: list[dict[str, object]] = []
    for run in raw_runs:
        if not isinstance(run, dict) or not isinstance(run.get("head_sha"), str):
            raise ValueError("GitHub Actions response contains an invalid workflow run")
        if run["head_sha"].lower() != requested_sha:
            continue
        status = run.get("status")
        conclusion = run.get("conclusion")
        if (not isinstance(status, str) or status not in RUN_STATUSES
                or (conclusion is not None and (not isinstance(conclusion, str) or conclusion not in RUN_CONCLUSIONS))):
            raise ValueError("GitHub Actions response contains an unsupported workflow state")
        run_number = run.get("run_number")
        if not isinstance(run_number, int) or isinstance(run_number, bool) or not 1 <= run_number <= 2**31 - 1:
            raise ValueError("GitHub Actions response contains an invalid run number")
        run_id = run.get("id")
        if not isinstance(run_id, int) or isinstance(run_id, bool) or not 1 <= run_id <= 2**63 - 1:
            raise ValueError("GitHub Actions response contains an invalid run ID")
        html_url = _safe_text(run.get("html_url"), maximum=512)
        parsed_url = urlparse(html_url)
        expected_path = f"/{GITHUB_REPOSITORY}/actions/runs/{run_id}"
        if (parsed_url.scheme != "https" or parsed_url.netloc != "github.com"
                or parsed_url.path != expected_path or parsed_url.username or parsed_url.password
                or parsed_url.query or parsed_url.fragment):
            raise ValueError("GitHub Actions response contains an unauthorized URL")
        name = _safe_text(run.get("name") or run.get("display_title"), maximum=160)
        event = _safe_text(run.get("event"), maximum=40)
        updated_at = _safe_text(run.get("updated_at"), maximum=40)
        runs.append({
            "name": name,
            "run_id": run_id,
            "run_number": run_number,
            "event": event,
            "status": status,
            "conclusion": conclusion,
            "updated_at": updated_at,
            "url": html_url,
        })

    return {
        "status": "ok",
        "provenance": "github_actions_api",
        "repository": GITHUB_REPOSITORY,
        "commit_sha": requested_sha,
        "total_count": len(runs),
        "runs": runs,
    }


if __name__ == "__main__":
    serve("github-mcp", 8002, preview_remediation_pr, read_commit_ci_runs)
