"""Structured JSON audit logging middleware for FastMCP tool calls."""

from __future__ import annotations

import json
import logging
import math
import sys
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol, TextIO

import mcp.types as mt
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext

from entra_fastmcp.auth import get_current_claims

if TYPE_CHECKING:
    from collections.abc import Mapping

    from fastmcp.tools import ToolResult


class TokenCounter(Protocol):
    """Protocol for pluggable token estimation/counting strategies."""

    def __call__(self, text: str) -> int:
        """Return token count for the given text."""
        ...


def estimate_tokens(text: str) -> int:
    """Deterministic zero-network token estimate (~4 characters per token)."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4))


def serialize_tool_arguments(arguments: Mapping[str, Any] | None) -> str:
    """Serialize tool arguments to compact JSON text for token counting."""
    if not arguments:
        return ""
    return json.dumps(dict(arguments), separators=(",", ":"), default=str)


def serialize_tool_result(result: ToolResult) -> str:
    """Extract text payload from a FastMCP ToolResult for token counting."""
    parts: list[str] = []
    for block in result.content:
        if isinstance(block, mt.TextContent):
            parts.append(block.text)
        else:
            parts.append(block.model_dump_json())

    if not parts and result.structured_content is not None:
        parts.append(json.dumps(result.structured_content, separators=(",", ":"), default=str))

    return "\n".join(parts)


class JsonAuditFormatter(logging.Formatter):
    """Formats audit log records as single-line JSON."""

    def format(self, record: logging.LogRecord) -> str:
        audit_data = getattr(record, "audit_data", None)
        if isinstance(audit_data, dict):
            return json.dumps(audit_data, separators=(",", ":"), default=str)

        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        return json.dumps(payload, separators=(",", ":"), default=str)


def configure_audit_logger(
    logger_name: str = "entra_fastmcp.audit",
    level: str = "INFO",
    stream: TextIO | None = None,
) -> logging.Logger:
    """Configure a non-propagating single-line JSON audit logger."""
    logger = logging.getLogger(logger_name)
    logger.setLevel(level.upper())
    logger.propagate = False

    handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    handler.setFormatter(JsonAuditFormatter())
    logger.handlers = [handler]
    return logger


class AuditLoggingMiddleware(Middleware):
    """Emits a structured JSON audit record for every MCP tool invocation."""

    def __init__(
        self,
        audit_logger: logging.Logger | None = None,
        token_counter: TokenCounter = estimate_tokens,
    ) -> None:
        self._logger = audit_logger if audit_logger is not None else configure_audit_logger()
        self._token_counter = token_counter

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        """Intercept tool calls and record caller, tool, latency, status, and token count."""
        start = time.perf_counter()
        claims = get_current_claims()
        tool_name = context.message.name
        input_tokens = self._token_counter(serialize_tool_arguments(context.message.arguments))
        output_tokens = 0
        status = "ok"
        error_type: str | None = None

        try:
            result = await call_next(context)
            output_tokens = self._token_counter(serialize_tool_result(result))
            if result.is_error:
                status = "error"
            return result
        except Exception as exc:
            status = "error"
            error_type = type(exc).__name__
            raise
        finally:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            record: dict[str, Any] = {
                "timestamp": datetime.now(UTC).isoformat(),
                "event": "mcp.tool_call",
                "user_sub": claims.sub if claims is not None else "anonymous",
                "user_oid": claims.oid if claims is not None else None,
                "tenant_id": claims.tid if claims is not None else None,
                "tool_name": tool_name,
                "latency_ms": latency_ms,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "token_count": input_tokens + output_tokens,
                "status": status,
            }
            if error_type is not None:
                record["error_type"] = error_type
            self._logger.info("mcp.tool_call", extra={"audit_data": record})
