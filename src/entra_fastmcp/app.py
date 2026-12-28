"""FastMCP server assembly and ASGI application factory."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from fastmcp import FastMCP
from starlette.middleware import Middleware
from starlette.responses import JSONResponse, Response

from entra_fastmcp import __version__
from entra_fastmcp.audit import AuditLoggingMiddleware, configure_audit_logger
from entra_fastmcp.auth import (
    EntraJWTAuthMiddleware,
    EntraJWTValidator,
    TokenValidator,
    get_current_claims,
)
from entra_fastmcp.config import Settings

if TYPE_CHECKING:
    import logging
    from collections.abc import AsyncGenerator

    from fastmcp.server.http import StarletteWithLifespan
    from starlette.requests import Request


def create_mcp_server(
    settings: Settings,
    audit_logger: logging.Logger | None = None,
) -> FastMCP:
    """Create and configure the FastMCP server, health route, and starter tools."""
    mcp = FastMCP(name=settings.service_name)
    mcp.add_middleware(AuditLoggingMiddleware(audit_logger=audit_logger))

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> Response:
        return JSONResponse(
            {
                "status": "ok",
                "service": settings.service_name,
                "version": __version__,
            },
            headers={"Cache-Control": "no-store"},
        )

    @mcp.tool()
    def whoami() -> dict[str, Any]:
        """Return identity claims for the authenticated Entra ID caller."""
        claims = get_current_claims()
        if claims is None:
            return {
                "sub": "anonymous",
                "oid": None,
                "tid": None,
                "preferred_username": None,
                "scopes": [],
                "roles": [],
            }
        return {
            "sub": claims.sub,
            "oid": claims.oid,
            "tid": claims.tid,
            "preferred_username": claims.preferred_username,
            "scopes": sorted(claims.scopes),
            "roles": sorted(claims.roles),
        }

    @mcp.tool()
    def echo(message: str) -> str:
        """Echo the supplied message back to the caller."""
        return message

    return mcp


def create_asgi_app(
    settings: Settings | None = None,
    validator: TokenValidator | None = None,
    audit_logger: logging.Logger | None = None,
) -> StarletteWithLifespan:
    """Build the ASGI application with Entra JWT validation and Streamable HTTP MCP transport."""
    resolved_settings = settings if settings is not None else Settings()  # type: ignore[call-arg]
    resolved_logger = (
        audit_logger
        if audit_logger is not None
        else configure_audit_logger(level=resolved_settings.log_level)
    )
    owned_validator: EntraJWTValidator | None = None
    if validator is not None:
        resolved_validator: TokenValidator = validator
    else:
        owned_validator = EntraJWTValidator(
            jwks_uri=resolved_settings.effective_jwks_uri,
            issuer=resolved_settings.effective_issuers,
            audience=resolved_settings.audiences,
            required_scopes=resolved_settings.required_scopes,
            required_roles=resolved_settings.required_roles,
            cache_ttl_seconds=resolved_settings.jwks_cache_ttl_seconds,
            leeway_seconds=resolved_settings.jwt_leeway_seconds,
        )
        resolved_validator = owned_validator

    mcp = create_mcp_server(settings=resolved_settings, audit_logger=resolved_logger)
    asgi_middleware = [
        Middleware(
            EntraJWTAuthMiddleware,
            validator=resolved_validator,
            exempt_paths=frozenset({"/healthz"}),
        )
    ]
    app = mcp.http_app(
        path="/mcp",
        middleware=asgi_middleware,
        stateless_http=True,
        json_response=True,
        transport="streamable-http",
    )

    if owned_validator is not None:
        inner_lifespan = app.router.lifespan_context
        validator_to_close = owned_validator

        @asynccontextmanager
        async def lifespan_with_cleanup(starlette_app: Any) -> AsyncGenerator[Any]:  # noqa: ANN401
            try:
                async with inner_lifespan(starlette_app) as state:
                    yield state
            finally:
                await validator_to_close.aclose()

        app.router.lifespan_context = lifespan_with_cleanup

    return app
