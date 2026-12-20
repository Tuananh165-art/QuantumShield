from typing import Literal
from uuid import UUID

from .transport import serve


def preview_remediation_pr(incident_id: UUID, mode: Literal["mock"] = "mock") -> dict[str, object]:
    """Return a simulated remediation PR preview for an incident."""
    if mode != "mock":
        raise ValueError("GitHub supports local mock previews only")
    return {"status": "PREVIEW", "provenance": "local_mock", "branch": f"remediation/{incident_id}",
            "title": f"Review remediation for incident {incident_id}"}


if __name__ == "__main__":
    serve("github-mcp", 8002, preview_remediation_pr)
