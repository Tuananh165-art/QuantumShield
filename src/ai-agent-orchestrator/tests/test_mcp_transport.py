import pytest

from qshield.mcp.transport import (
    RetryableMcpError,
    create_server,
    load_mcp_token,
    require_mcp_bearer,
    require_credential_distinct_from_key,
)


@pytest.mark.parametrize("token", [None, "short", "g" * 64, "a" * 65])
def test_load_mcp_token_rejects_missing_or_weak_token(monkeypatch, token):
    if token is None:
        monkeypatch.delenv("QS_MCP_TOKEN", raising=False)
    else:
        monkeypatch.setenv("QS_MCP_TOKEN", token)

    with pytest.raises(RuntimeError, match="at least 32 random bytes"):
        load_mcp_token()


@pytest.mark.parametrize("key", [b"a" * 64, bytes.fromhex("a" * 64)])
def test_mcp_token_must_differ_from_local_signing_key(key):
    with pytest.raises(RuntimeError, match="must differ from the local signing key"):
        require_credential_distinct_from_key("a" * 64, key, "MCP bearer token")


@pytest.mark.asyncio
@pytest.mark.parametrize("headers", [[], [(b"authorization", b"Bearer wrong")], [
    (b"authorization", b"Bearer " + b"a" * 64),
    (b"authorization", b"Bearer " + b"a" * 64),
]])
async def test_mcp_route_rejects_missing_invalid_or_duplicate_bearer(headers):
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    wrapped = require_mcp_bearer(app, "a" * 64)
    responses = []

    async def send(message):
        responses.append(message)

    await wrapped(
        {"type": "http", "path": "/mcp", "headers": headers},
        lambda: None,
        send,
    )

    assert not called
    assert responses[0]["status"] == 401
    assert responses[1]["body"] == b"Unauthorized"


@pytest.mark.asyncio
async def test_mcp_bearer_allows_valid_token_and_health_check():
    calls = []

    async def app(scope, receive, send):
        calls.append(scope["path"])

    wrapped = require_mcp_bearer(app, "a" * 64)
    for path, method, headers in (
        ("/mcp", "POST", [(b"authorization", b"Bearer " + b"a" * 64)]),
        ("/healthz", "GET", []),
    ):
        await wrapped({"type": "http", "path": path, "method": method, "headers": headers}, lambda: None, lambda _: None)

    assert calls == ["/mcp", "/healthz"]


@pytest.mark.asyncio
async def test_mcp_health_bypass_is_get_only():
    called = False
    responses = []

    async def app(scope, receive, send):
        nonlocal called
        called = True

    async def send(message):
        responses.append(message)

    wrapped = require_mcp_bearer(app, "a" * 64)
    await wrapped({"type": "http", "path": "/healthz", "method": "POST", "headers": []}, lambda: None, send)

    assert not called
    assert responses[0]["status"] == 401


def test_mcp_tool_boundary_returns_typed_retryable_transport_status(monkeypatch):
    import sys
    from types import ModuleType

    registered = []

    class Server:
        def __init__(self, _name):
            pass

        def tool(self):
            return lambda function: registered.append(function)

        def custom_route(self, *_args, **_kwargs):
            return lambda function: function

    module = ModuleType("mcp.server.mcpserver")
    module.MCPServer = Server
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", module)

    def tool():
        raise RetryableMcpError("provider unavailable")

    create_server("test", tool)

    assert registered[0]() == {"status": "RETRYABLE_TRANSPORT_ERROR"}
