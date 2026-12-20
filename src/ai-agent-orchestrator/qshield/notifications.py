from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import httpx2

from .evidence import MLDSA65_SIGNATURE_BASE64_CHARS, MLDSA65_SIGNATURE_BYTES
from .privacy import redact_for_llm

_SLACK_PATH = re.compile(r"^/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+$")
_DISCORD_PATH = re.compile(r"^/api/webhooks/[0-9]{17,20}/[A-Za-z0-9._-]+$")
_SAFE_KEY_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PLAIN_TEXT_TRANSLATION = str.maketrans({
    "\\": "＼", "&": "＆", "<": "‹", ">": "›", "@": "＠",
    "*": "＊", "_": "＿", "~": "～", "`": "ˋ",
    "[": "［", "]": "］", "(": "（", ")": "）", "|": "｜", "#": "＃",
    ":": "：", "/": "／", ".": "．",
})


def _safe_notification_summary(value: str) -> str:
    visible = "".join(character for character in value if unicodedata.category(character) not in {"Cc", "Cf", "Cs"})
    return " ".join(visible.split()).translate(_PLAIN_TEXT_TRANSLATION)[:400]


def _validate_webhook_url(value: str) -> tuple[str, str]:
    if (not isinstance(value, str) or not value
            or any(ord(character) <= 32 or ord(character) == 127 for character in value)):
        raise ValueError("unsupported approval webhook URL")
    try:
        parts = urlsplit(value)
        port = parts.port
    except (AttributeError, TypeError, ValueError):
        raise ValueError("unsupported approval webhook URL") from None
    if (parts.scheme != "https" or parts.username or parts.password or parts.query or parts.fragment
            or port not in (None, 443) or not parts.netloc or "%" in parts.path):
        raise ValueError("unsupported approval webhook URL")
    host = (parts.hostname or "").lower()
    if host == "hooks.slack.com" and _SLACK_PATH.fullmatch(parts.path):
        return "slack", value
    if host == "discord.com" and _DISCORD_PATH.fullmatch(parts.path):
        return "discord", urlunsplit((parts.scheme, parts.netloc, parts.path, "wait=true", ""))
    raise ValueError("unsupported approval webhook URL")


def _approval_message(incident: dict) -> tuple[str, str]:
    if incident.get("status") != "NEEDS_APPROVAL":
        raise ValueError("incident is not waiting for approval")
    target = incident.get("target")
    evidence = incident.get("evidence")
    signature = evidence.get("signature") if isinstance(evidence, dict) else None
    rca = incident.get("rca")
    if (not isinstance(target, dict) or target.get("namespace") != "boutique"
            or not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", str(target.get("name", "")))
            or not isinstance(rca, dict) or not isinstance(rca.get("summary"), str)
            or not isinstance(signature, dict) or signature.get("algorithm") != "ML-DSA-65"
            or not isinstance(signature.get("key_id"), str)
            or not _SAFE_KEY_ID.fullmatch(signature["key_id"])
            or not isinstance(signature.get("manifest_sha256"), str)
            or not _SHA256.fullmatch(signature["manifest_sha256"])
            or not isinstance(signature.get("signature_base64"), str)
            or len(signature["signature_base64"]) != MLDSA65_SIGNATURE_BASE64_CHARS
            or not isinstance(evidence.get("archive_sha256"), str)
            or not _SHA256.fullmatch(evidence["archive_sha256"])):
        raise ValueError("incident approval summary is incomplete")
    try:
        signature_bytes = base64.b64decode(signature["signature_base64"], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("incident approval signature is invalid") from None
    if (len(signature_bytes) != MLDSA65_SIGNATURE_BYTES
            or base64.b64encode(signature_bytes).decode("ascii") != signature["signature_base64"]):
        raise ValueError("incident approval signature is invalid")
    incident_id = str(UUID(str(incident.get("id"))))
    pod_uid = str(UUID(str(target.get("uid"))))
    summary = _safe_notification_summary(redact_for_llm(rca["summary"], max_chars=2_000))
    message = (
        "QuantumShield approval required\n"
        f"Incident: {incident_id}\n"
        f"Target: boutique/{target['name']} (Pod UID {pod_uid})\n"
        f"RCA: {summary}\n"
        f"Evidence: ML-DSA-65 key {signature['key_id']}, manifest SHA-256 {signature['manifest_sha256']}, "
        f"archive SHA-256 {evidence['archive_sha256']}\n"
        "Open the internal QuantumShield dashboard at /ui to review and decide.\n"
        f"ML-DSA-65 signature base64: {signature['signature_base64']}"
    )
    return message, signature["signature_base64"]


async def send_approval_notification(webhook_url: str, incident: dict) -> None:
    provider, endpoint = _validate_webhook_url(webhook_url)
    message, _ = _approval_message(incident)
    if provider == "slack":
        payload = {"text": message}
    else:
        receipt, signature_text = message.rsplit("\nML-DSA-65 signature base64: ", maxsplit=1)
        fields = [
            {"name": f"Signature {offset // 900 + 1}", "value": signature_text[offset:offset + 900]}
            for offset in range(0, len(signature_text), 900)
        ]
        payload = {
            "content": f"QuantumShield approval required for incident {incident['id']}; review /ui.",
            "embeds": [{"title": "Signed evidence receipt — ML-DSA-65", "description": receipt, "fields": fields}],
            "allowed_mentions": {"parse": []},
        }
    async with httpx2.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        response = await client.post(endpoint, json=payload)
        response.raise_for_status()
