"""Application configuration loaded from environment variables."""

from __future__ import annotations

import re

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_TOKEN_SPLIT_RE = re.compile(r"[,\s]+")


def _parse_token_tuple(raw: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item for item in _TOKEN_SPLIT_RE.split(raw.strip()) if item))


def _parse_token_set(raw: str) -> frozenset[str]:
    return frozenset(_parse_token_tuple(raw))


class Settings(BaseSettings):
    """Runtime settings for the Entra-protected FastMCP server."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = "entra-fastmcp"
    host: str = "0.0.0.0"  # noqa: S104
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"

    entra_tenant_id: str = Field(min_length=1)
    entra_audience: str = Field(min_length=1)
    entra_issuer: str | None = None
    entra_allow_v1_issuer: bool = False
    entra_jwks_uri: str | None = None
    entra_required_scopes: str = ""
    entra_required_roles: str = ""
    jwks_cache_ttl_seconds: int = Field(default=3600, ge=1)
    jwt_leeway_seconds: int = Field(default=30, ge=0)

    @property
    def audiences(self) -> tuple[str, ...]:
        """Accepted JWT audience (`aud`) values."""
        return _parse_token_tuple(self.entra_audience)

    @property
    def effective_issuers(self) -> tuple[str, ...]:
        """Accepted Entra ID token issuer(s)."""
        if self.entra_issuer:
            parsed = _parse_token_tuple(self.entra_issuer)
            if parsed:
                return parsed
        v2_issuer = f"https://login.microsoftonline.com/{self.entra_tenant_id}/v2.0"
        if self.entra_allow_v1_issuer:
            v1_issuer = f"https://sts.windows.net/{self.entra_tenant_id}/"
            return (v2_issuer, v1_issuer)
        return (v2_issuer,)

    @property
    def effective_issuer(self) -> str:
        """Primary expected Entra ID token issuer."""
        return self.effective_issuers[0]

    @property
    def effective_jwks_uri(self) -> str:
        """Entra ID v2 JWKS discovery endpoint."""
        if self.entra_jwks_uri:
            return self.entra_jwks_uri
        return f"https://login.microsoftonline.com/{self.entra_tenant_id}/discovery/v2.0/keys"

    @property
    def required_scopes(self) -> frozenset[str]:
        """Delegated scopes (`scp` claim) required on incoming tokens."""
        return _parse_token_set(self.entra_required_scopes)

    @property
    def required_roles(self) -> frozenset[str]:
        """App roles (`roles` claim) required on incoming tokens."""
        return _parse_token_set(self.entra_required_roles)
