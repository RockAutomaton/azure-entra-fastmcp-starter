"""Microsoft Entra ID JWT validation and pure ASGI auth middleware."""

from __future__ import annotations

import asyncio
import time
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

import httpx
import jwt
from jwt import PyJWK
from starlette.responses import JSONResponse

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from starlette.types import ASGIApp, Receive, Scope, Send


class AuthError(Exception):
    """Raised when a bearer token is missing or invalid."""

    status_code: int = 401

    def __init__(self, detail: str = "Invalid or missing bearer token") -> None:
        super().__init__(detail)
        self.detail = detail


class ForbiddenError(AuthError):
    """Raised when a valid token lacks required scopes or roles."""

    status_code: int = 403

    def __init__(self, detail: str = "Insufficient token permissions") -> None:
        super().__init__(detail)


@dataclass(frozen=True, slots=True)
class EntraClaims:
    """Validated claims extracted from a Microsoft Entra ID JWT."""

    sub: str
    oid: str | None = None
    tid: str | None = None
    preferred_username: str | None = None
    scopes: frozenset[str] = frozenset()
    roles: frozenset[str] = frozenset()
    raw: Mapping[str, Any] = field(default_factory=dict)


_current_claims: ContextVar[EntraClaims | None] = ContextVar("entra_claims", default=None)


def get_current_claims() -> EntraClaims | None:
    """Return validated Entra claims for the active request context, if any."""
    return _current_claims.get()


def set_current_claims(claims: EntraClaims) -> Token[EntraClaims | None]:
    """Bind validated Entra claims to the active request context."""
    return _current_claims.set(claims)


def reset_current_claims(token: Token[EntraClaims | None]) -> None:
    """Restore the previous Entra claims context."""
    _current_claims.reset(token)


class TokenValidator(Protocol):
    """Protocol for async bearer token validators."""

    async def validate(self, token: str) -> EntraClaims:
        """Validate a raw bearer token and return extracted claims."""
        ...


class EntraJWTValidator:
    """Validates Microsoft Entra ID RS256 JWTs against a cached JWKS endpoint."""

    def __init__(
        self,
        *,
        jwks_uri: str,
        issuer: str | Sequence[str],
        audience: str | Sequence[str],
        required_scopes: frozenset[str] = frozenset(),
        required_roles: frozenset[str] = frozenset(),
        cache_ttl_seconds: int = 3600,
        leeway_seconds: int = 30,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._jwks_uri = jwks_uri
        self._issuers: tuple[str, ...] = (issuer,) if isinstance(issuer, str) else tuple(issuer)
        self._audiences: tuple[str, ...] = (
            (audience,) if isinstance(audience, str) else tuple(audience)
        )
        self._required_scopes = required_scopes
        self._required_roles = required_roles
        self._cache_ttl_seconds = cache_ttl_seconds
        self._leeway_seconds = leeway_seconds
        self._http_client = http_client
        self._owns_client = http_client is None
        self._jwks_lock = asyncio.Lock()
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._cache_expires_at: float = 0.0

    async def aclose(self) -> None:
        """Close the internally managed HTTP client, if any."""
        if self._owns_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=10.0)
        return self._http_client

    async def _fetch_jwks(self, *, force_refresh: bool = False) -> dict[str, dict[str, Any]]:
        now = time.monotonic()
        if not force_refresh and self._keys_by_kid and now < self._cache_expires_at:
            return self._keys_by_kid

        async with self._jwks_lock:
            now = time.monotonic()
            if not force_refresh and self._keys_by_kid and now < self._cache_expires_at:
                return self._keys_by_kid

            client = self._get_client()
            try:
                response = await client.get(self._jwks_uri)
                response.raise_for_status()
                payload = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise AuthError("Unable to retrieve signing keys") from exc

            raw_keys = payload.get("keys") if isinstance(payload, dict) else None
            if not isinstance(raw_keys, list):
                raise AuthError("Invalid JWKS response")

            parsed: dict[str, dict[str, Any]] = {}
            for entry in raw_keys:
                if isinstance(entry, dict):
                    kid = entry.get("kid")
                    if isinstance(kid, str) and kid:
                        parsed[kid] = entry

            self._keys_by_kid = parsed
            self._cache_expires_at = time.monotonic() + self._cache_ttl_seconds
            return self._keys_by_kid

    async def _resolve_signing_jwk(self, kid: str) -> dict[str, Any]:
        keys = await self._fetch_jwks(force_refresh=False)
        jwk = keys.get(kid)
        if jwk is not None:
            return jwk

        refreshed = await self._fetch_jwks(force_refresh=True)
        jwk = refreshed.get(kid)
        if jwk is None:
            raise AuthError("Unknown token signing key")
        return jwk

    async def validate(self, token: str) -> EntraClaims:
        """Validate a raw Entra ID JWT and enforce configured scopes/roles."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthError("Malformed token header") from exc

        alg = header.get("alg")
        if alg != "RS256":
            raise AuthError("Unsupported token algorithm")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AuthError("Missing token key identifier")

        jwk_data = await self._resolve_signing_jwk(kid)
        try:
            signing_key = PyJWK.from_dict(jwk_data, algorithm="RS256").key
            payload: dict[str, Any] = jwt.decode(
                token,
                key=signing_key,
                algorithms=["RS256"],
                audience=self._audiences,
                issuer=self._issuers,
                leeway=self._leeway_seconds,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthError("Token validation failed") from exc

        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub:
            raise AuthError("Token missing subject claim")

        raw_scp = payload.get("scp")
        scopes = (
            frozenset(item for item in raw_scp.split() if item)
            if isinstance(raw_scp, str)
            else frozenset()
        )
        raw_roles = payload.get("roles")
        roles = (
            frozenset(item for item in raw_roles if isinstance(item, str) and item)
            if isinstance(raw_roles, list)
            else frozenset()
        )

        if self._required_scopes and not self._required_scopes.issubset(scopes):
            raise ForbiddenError("Token missing required scope")

        if self._required_roles and not self._required_roles.issubset(roles):
            raise ForbiddenError("Token missing required role")

        oid = payload.get("oid")
        tid = payload.get("tid")
        preferred_username = payload.get("preferred_username")

        return EntraClaims(
            sub=sub,
            oid=oid if isinstance(oid, str) else None,
            tid=tid if isinstance(tid, str) else None,
            preferred_username=(
                preferred_username if isinstance(preferred_username, str) else None
            ),
            scopes=scopes,
            roles=roles,
            raw=dict(payload),
        )


def _extract_bearer_token(scope: Scope) -> str | None:
    headers = scope.get("headers") or ()
    for name, value in headers:
        if name.lower() == b"authorization":
            scheme, _, credentials = value.decode("latin-1").partition(" ")
            token = credentials.strip()
            if scheme.lower() == "bearer" and token:
                return token
            return None
    return None


class EntraJWTAuthMiddleware:
    """Pure ASGI middleware enforcing Entra ID bearer tokens on non-exempt HTTP paths."""

    def __init__(
        self,
        app: ASGIApp,
        validator: TokenValidator,
        exempt_paths: frozenset[str] = frozenset({"/healthz"}),
    ) -> None:
        self._app = app
        self._validator = validator
        self._exempt_paths = exempt_paths

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") in self._exempt_paths:
            await self._app(scope, receive, send)
            return

        token = _extract_bearer_token(scope)
        if token is None:
            response = JSONResponse(
                {"error": "unauthorized", "detail": "Missing or malformed bearer token"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        try:
            claims = await self._validator.validate(token)
        except ForbiddenError as exc:
            response = JSONResponse(
                {"error": "forbidden", "detail": exc.detail},
                status_code=exc.status_code,
            )
            await response(scope, receive, send)
            return
        except AuthError as exc:
            response = JSONResponse(
                {"error": "unauthorized", "detail": exc.detail},
                status_code=exc.status_code,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state["entra_claims"] = claims
        ctx_token = set_current_claims(claims)
        try:
            await self._app(scope, receive, send)
        finally:
            reset_current_claims(ctx_token)
