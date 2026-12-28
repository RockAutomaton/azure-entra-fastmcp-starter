"""Unit tests for structured JSON audit logging."""

from __future__ import annotations

import io
import json
import logging

import mcp.types as mt
import pytest
from fastmcp.server.middleware import MiddlewareContext
from fastmcp.tools import ToolResult

from entra_fastmcp.audit import (
    AuditLoggingMiddleware,
    JsonAuditFormatter,
    configure_audit_logger,
    estimate_tokens,
)
from entra_fastmcp.auth import EntraClaims, reset_current_claims, set_current_claims


def test_estimate_tokens() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("a") == 1
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2


def test_json_audit_formatter_fallback() -> None:
    formatter = JsonAuditFormatter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello",
        args=(),
        exc_info=None,
    )
    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "test"
    assert parsed["message"] == "hello"


async def test_audit_middleware_logs_success() -> None:
    stream = io.StringIO()
    logger = configure_audit_logger("entra_fastmcp.test.audit.success", stream=stream)
    middleware = AuditLoggingMiddleware(audit_logger=logger)

    params = mt.CallToolRequestParams(name="echo", arguments={"message": "hello world"})
    context = MiddlewareContext(message=params)

    async def call_next(context: MiddlewareContext[mt.CallToolRequestParams]) -> ToolResult:
        return ToolResult(content=[mt.TextContent(type="text", text="hello world")])

    ctx_token = set_current_claims(EntraClaims(sub="sub-123", oid="oid-456", tid="tid-789"))
    try:
        result = await middleware.on_call_tool(context, call_next)
    finally:
        reset_current_claims(ctx_token)

    assert not result.is_error
    record = json.loads(stream.getvalue().strip())
    assert record["event"] == "mcp.tool_call"
    assert record["user_sub"] == "sub-123"
    assert record["user_oid"] == "oid-456"
    assert record["tenant_id"] == "tid-789"
    assert record["tool_name"] == "echo"
    assert record["latency_ms"] >= 0
    assert record["input_tokens"] > 0
    assert record["output_tokens"] > 0
    assert record["token_count"] == record["input_tokens"] + record["output_tokens"]
    assert record["status"] == "ok"


async def test_audit_middleware_logs_exception() -> None:
    stream = io.StringIO()
    logger = configure_audit_logger("entra_fastmcp.test.audit.error", stream=stream)
    middleware = AuditLoggingMiddleware(audit_logger=logger)

    params = mt.CallToolRequestParams(name="boom", arguments={"x": 1})
    context = MiddlewareContext(message=params)

    async def call_next(context: MiddlewareContext[mt.CallToolRequestParams]) -> ToolResult:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await middleware.on_call_tool(context, call_next)

    record = json.loads(stream.getvalue().strip())
    assert record["user_sub"] == "anonymous"
    assert record["tool_name"] == "boom"
    assert record["status"] == "error"
    assert record["error_type"] == "RuntimeError"
    assert record["output_tokens"] == 0
    assert record["token_count"] == record["input_tokens"]
