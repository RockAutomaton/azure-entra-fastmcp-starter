"""End-to-end ASGI tests for /healthz, Entra JWT enforcement, MCP tools, and audit logs."""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING, Any

import httpx

from entra_fastmcp.app import create_asgi_app
from entra_fastmcp.audit import configure_audit_logger
from entra_fastmcp.auth import EntraJWTValidator
from tests.conftest import (
    AUDIENCE,
    ISSUER,
    JWKS_URI,
    TENANT_ID,
    KeyPair,
    MockJWKSServer,
    sign_entra_token,
)

if TYPE_CHECKING:
    from entra_fastmcp.config import Settings

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _build_test_app(
    settings: Settings,
    primary_key: KeyPair,
    stream: io.StringIO,
):
    jwks_server = MockJWKSServer([primary_key])
    validator = EntraJWTValidator(
        jwks_uri=JWKS_URI,
        issuer=ISSUER,
        audience=AUDIENCE,
        required_scopes=settings.required_scopes,
        required_roles=settings.required_roles,
        http_client=jwks_server.client(),
    )
    audit_logger = configure_audit_logger(
        logger_name="entra_fastmcp.test.server",
        stream=stream,
    )
    return create_asgi_app(settings=settings, validator=validator, audit_logger=audit_logger)


def _tool_call_body(call_id: int, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }


async def test_healthz_is_exempt_from_auth(test_settings: Settings, primary_key: KeyPair) -> None:
    app = _build_test_app(test_settings, primary_key, io.StringIO())
    async with (
        app.lifespan(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        response = await client.get("/healthz")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == test_settings.service_name


async def test_mcp_rejects_missing_or_invalid_token(
    test_settings: Settings,
    primary_key: KeyPair,
) -> None:
    app = _build_test_app(test_settings, primary_key, io.StringIO())
    async with (
        app.lifespan(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        no_auth = await client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json=_tool_call_body(1, "echo", {"message": "hi"}),
        )
        assert no_auth.status_code == 401
        assert no_auth.headers["www-authenticate"] == "Bearer"

        bad_token = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "Authorization": "Bearer not-a-jwt"},
            json=_tool_call_body(2, "echo", {"message": "hi"}),
        )
        assert bad_token.status_code == 401


async def test_mcp_rejects_missing_scope_with_403(
    test_settings: Settings,
    primary_key: KeyPair,
) -> None:
    app = _build_test_app(test_settings, primary_key, io.StringIO())
    token = sign_entra_token(primary_key, scp="other.scope")
    async with (
        app.lifespan(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        response = await client.post(
            "/mcp",
            headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"},
            json=_tool_call_body(1, "echo", {"message": "hi"}),
        )

    assert response.status_code == 403


async def test_mcp_tool_calls_return_result_and_emit_audit_logs(
    test_settings: Settings,
    primary_key: KeyPair,
) -> None:
    stream = io.StringIO()
    app = _build_test_app(test_settings, primary_key, stream)
    token = sign_entra_token(
        primary_key,
        sub="entra-sub-42",
        oid="entra-oid-99",
        preferred_username="dev@example.com",
        scp="mcp.invoke",
        roles=["Mcp.User"],
    )
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}

    async with (
        app.lifespan(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        whoami_resp = await client.post(
            "/mcp",
            headers=headers,
            json=_tool_call_body(1, "whoami", {}),
        )
        echo_resp = await client.post(
            "/mcp",
            headers=headers,
            json=_tool_call_body(2, "echo", {"message": "ping"}),
        )

    assert whoami_resp.status_code == 200
    whoami_payload = whoami_resp.json()["result"]
    assert whoami_payload["structuredContent"]["sub"] == "entra-sub-42"
    assert whoami_payload["structuredContent"]["oid"] == "entra-oid-99"
    assert whoami_payload["structuredContent"]["tid"] == TENANT_ID
    assert whoami_payload["structuredContent"]["preferred_username"] == "dev@example.com"
    assert whoami_payload["structuredContent"]["scopes"] == ["mcp.invoke"]
    assert whoami_payload["structuredContent"]["roles"] == ["Mcp.User"]

    assert echo_resp.status_code == 200
    echo_payload = echo_resp.json()["result"]
    assert echo_payload["content"][0]["text"] == "ping"

    audit_lines = [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]
    assert len(audit_lines) == 2

    whoami_log, echo_log = audit_lines
    assert whoami_log["user_sub"] == "entra-sub-42"
    assert whoami_log["tool_name"] == "whoami"
    assert whoami_log["latency_ms"] >= 0
    assert whoami_log["token_count"] > 0
    assert whoami_log["status"] == "ok"

    assert echo_log["user_sub"] == "entra-sub-42"
    assert echo_log["tool_name"] == "echo"
    assert echo_log["latency_ms"] >= 0
    assert echo_log["token_count"] > 0
    assert echo_log["status"] == "ok"


async def test_mcp_full_handshake_and_tools_list(
    test_settings: Settings,
    primary_key: KeyPair,
) -> None:
    stream = io.StringIO()
    app = _build_test_app(test_settings, primary_key, stream)
    token = sign_entra_token(primary_key, sub="handshake-sub", scp="mcp.invoke")
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}

    async with (
        app.lifespan(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client,
    ):
        init_resp = await client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        init_result = init_resp.json()["result"]
        assert init_result["serverInfo"]["name"] == test_settings.service_name

        notif_resp = await client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert notif_resp.status_code in (200, 202)

        list_resp = await client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert list_resp.status_code == 200
        tools = {t["name"]: t for t in list_resp.json()["result"]["tools"]}
        assert {"whoami", "echo"} <= tools.keys()
        assert "inputSchema" in tools["echo"]

        call_resp = await client.post(
            "/mcp",
            headers=headers,
            json=_tool_call_body(3, "echo", {"message": "handshake-ok"}),
        )
        assert call_resp.status_code == 200
        assert call_resp.json()["result"]["content"][0]["text"] == "handshake-ok"


async def test_lifespan_closes_owned_validator(
    test_settings: Settings,
    monkeypatch: Any,
) -> None:
    closed = False
    original_aclose = EntraJWTValidator.aclose

    async def tracking_aclose(self: EntraJWTValidator) -> None:
        nonlocal closed
        closed = True
        await original_aclose(self)

    monkeypatch.setattr(EntraJWTValidator, "aclose", tracking_aclose)
    app = create_asgi_app(settings=test_settings, audit_logger=configure_audit_logger("test.close"))

    async with app.lifespan(app):
        assert not closed

    assert closed


def test_main_runs_uvicorn_with_proxy_headers(monkeypatch: Any) -> None:
    import entra_fastmcp.__main__ as entrypoint

    captured: dict[str, Any] = {}

    def fake_run(app: Any, **kwargs: Any) -> None:
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setenv("ENTRA_TENANT_ID", TENANT_ID)
    monkeypatch.setenv("ENTRA_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("HOST", "127.0.0.1")
    monkeypatch.setenv("PORT", "9123")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    monkeypatch.setattr(entrypoint.uvicorn, "run", fake_run)

    entrypoint.main()

    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 9123
    assert captured["log_level"] == "debug"
    assert captured["proxy_headers"] is True
