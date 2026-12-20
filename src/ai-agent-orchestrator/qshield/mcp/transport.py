import hmac
import os
import re
from collections.abc import Callable
from functools import wraps


class RetryableMcpError(ConnectionError):
    """A provider transport failure safe for the orchestrator to retry from its checkpoint."""


def load_mcp_token() -> str:
    token = os.getenv("QS_MCP_TOKEN", "")
    if len(token) < 64 or len(token) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", token):
        raise RuntimeError("MCP bearer token must be at least 32 random bytes encoded as hex")
    return token


def require_credential_distinct_from_key(credential: str, key: bytes, name: str) -> None:
    representations = [credential.encode("utf-8")]
    if re.fullmatch(r"[0-9a-fA-F]+", credential) and len(credential) % 2 == 0:
        representations.append(bytes.fromhex(credential))
    if any(hmac.compare_digest(representation, key) for representation in representations):
        raise RuntimeError(f"{name} must differ from the local signing key")


def require_mcp_bearer(app, token: str):
    expected = f"Bearer {token}".encode("ascii")

    async def authenticated(scope, receive, send):
        if scope["type"] != "http" or (scope.get("path") == "/healthz" and scope.get("method") == "GET"):
            await app(scope, receive, send)
            return
        supplied = [value for name, value in scope.get("headers", []) if name.lower() == b"authorization"]
        if len(supplied) != 1 or not hmac.compare_digest(supplied[0], expected):
            await send({
                "type": "http.response.start", "status": 401,
                "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", b"12")],
            })
            await send({"type": "http.response.body", "body": b"Unauthorized"})
            return
        await app(scope, receive, send)

    return authenticated


def create_server(name: str, *tools: Callable):
    from mcp.server.mcpserver import MCPServer
    from starlette.responses import JSONResponse

    server = MCPServer(name)
    for tool in tools:
        @wraps(tool)
        def report_retryable_transport(*args, _tool=tool, **kwargs):
            try:
                return _tool(*args, **kwargs)
            except RetryableMcpError:
                return {"status": "RETRYABLE_TRANSPORT_ERROR"}

        server.tool()(report_retryable_transport)

    @server.custom_route("/healthz", methods=["GET"])
    async def health(request):
        return JSONResponse({"status": "ok"})

    return server


def serve(name: str, port: int, *tools: Callable) -> None:
    import uvicorn

    server = create_server(name, *tools)
    app = server.streamable_http_app(
        host="0.0.0.0", streamable_http_path="/mcp", stateless_http=True, json_response=True,
        max_request_body_size=64 * 1024,
    )
    uvicorn.run(require_mcp_bearer(app, load_mcp_token()), host="0.0.0.0", port=port,
                log_level="info", access_log=False)
