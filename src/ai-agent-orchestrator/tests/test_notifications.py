from types import SimpleNamespace

import pytest

from qshield import notifications


INCIDENT = {
    "id": "e07e1c6e-eac8-4a93-a90f-0e2f15c40789",
    "status": "NEEDS_APPROVAL",
    "target": {
        "namespace": "boutique", "name": "paymentservice-abc",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
    },
    "rca": {"summary": "Email user@example.com; token=secret"},
    "evidence": {
        "archive_sha256": "a" * 64,
        "signature": {
            "algorithm": "ML-DSA-65", "key_id": "local-key-1", "manifest_sha256": "b" * 64,
            "signature_base64": "Q" * notifications.MLDSA65_SIGNATURE_BASE64_CHARS,
        },
    },
}


@pytest.mark.parametrize(
    ("url", "provider"),
    [
        ("https://hooks.slack.com/services/T00000000/B00000000/secret", "slack"),
        ("https://discord.com/api/webhooks/123456789012345678/token", "discord"),
    ],
)
async def test_approval_notification_sends_only_redacted_summary_and_signed_receipt(
    monkeypatch, url, provider
):
    requests = []
    client_options = []

    class Client:
        def __init__(self, **kwargs):
            client_options.append(kwargs)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def post(self, endpoint, *, json):
            requests.append((endpoint, json))
            return SimpleNamespace(raise_for_status=lambda: None)

    sanitized = []
    monkeypatch.setattr(notifications.httpx2, "AsyncClient", Client)
    monkeypatch.setattr(
        notifications, "redact_for_llm",
        lambda text, *, max_chars: sanitized.append((text, max_chars)) or "sanitized RCA",
    )

    await notifications.send_approval_notification(url, INCIDENT)

    assert sanitized == [(INCIDENT["rca"]["summary"], 2_000)]
    endpoint, payload = requests[0]
    assert endpoint.startswith(url.split("/api/")[0] if provider == "discord" else url)
    rendered = payload["text"] if provider == "slack" else (
        payload["embeds"][0]["description"]
        + "".join(field["value"] for field in payload["embeds"][0]["fields"])
    )
    assert "sanitized RCA" in rendered
    assert INCIDENT["id"] in rendered
    assert "user@example.com" not in rendered and "token=secret" not in rendered
    assert INCIDENT["evidence"]["archive_sha256"] in rendered
    assert "ML-DSA-65" in rendered and "local-key-1" in rendered
    assert INCIDENT["evidence"]["signature"]["signature_base64"] in rendered
    if provider == "discord":
        assert payload["allowed_mentions"] == {"parse": []}
        assert "?wait=true" in endpoint
        embed = payload["embeds"][0]
        assert all(len(field["value"]) <= 1_024 for field in embed["fields"])
        assert sum(len(value) for value in [embed["title"], embed["description"]]
                   + [field["name"] + field["value"] for field in embed["fields"]]) <= 6_000
    assert client_options[0]["follow_redirects"] is False


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.slack.com/services/T/B/token",
        "https://user@hooks.slack.com/services/T/B/token",
        "https://hooks.slack.com.evil.example/services/T/B/token",
        "https://hooks.slack.com:8443/services/T/B/token",
        "https://hooks.slack.com/services/T/B/token?x=1",
        "https://hooks.slack.com/services/T/B/token\n",
        "https://discord.com/api/webhooks/not-a-snowflake/token",
        "https://discordapp.com/api/webhooks/123456789012345678/token",
    ],
)
async def test_approval_notification_rejects_unapproved_webhook_urls(monkeypatch, url):
    monkeypatch.setattr(notifications, "redact_for_llm", lambda *_args, **_kwargs: "redacted")
    with pytest.raises(ValueError, match="unsupported approval webhook URL"):
        await notifications.send_approval_notification(url, INCIDENT)


async def test_approval_notification_fails_closed_when_presidio_redaction_fails(monkeypatch):
    class ForbiddenClient:
        def __init__(self, **_kwargs):
            raise AssertionError("HTTP client must not be created")

    monkeypatch.setattr(notifications.httpx2, "AsyncClient", ForbiddenClient)
    monkeypatch.setattr(
        notifications, "redact_for_llm",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("redaction unavailable")),
    )

    with pytest.raises(RuntimeError, match="redaction unavailable"):
        await notifications.send_approval_notification(
            "https://hooks.slack.com/services/T/B/token", INCIDENT
        )


async def test_approval_notification_defangs_markdown_links_mentions_and_bidi_controls(monkeypatch):
    requests = []

    class Client:
        def __init__(self, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def post(self, endpoint, *, json):
            requests.append(json)
            return SimpleNamespace(raise_for_status=lambda: None)

    monkeypatch.setattr(notifications.httpx2, "AsyncClient", Client)
    monkeypatch.setattr(
        notifications, "redact_for_llm",
        lambda *_args, **_kwargs: "[click](https://evil.example) **bold** @everyone\u202e",
    )

    await notifications.send_approval_notification(
        "https://hooks.slack.com/services/T/B/token", INCIDENT
    )

    summary = next(line.removeprefix("RCA: ") for line in requests[0]["text"].splitlines()
                   if line.startswith("RCA: "))
    assert "[click]" not in summary and "**" not in summary
    assert "https://evil.example" not in summary
    assert "@everyone" not in summary and "\u202e" not in summary
