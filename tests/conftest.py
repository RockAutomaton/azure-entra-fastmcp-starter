"""Shared pytest fixtures for Entra JWT and FastMCP tests."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from entra_fastmcp.config import Settings

TENANT_ID = "11111111-1111-1111-1111-111111111111"
AUDIENCE = "api://22222222-2222-2222-2222-222222222222"
ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
JWKS_URI = f"https://login.microsoftonline.com/{TENANT_ID}/discovery/v2.0/keys"


@dataclass(frozen=True)
class KeyPair:
    """Ephemeral RSA signing keypair and its public JWK representation."""

    kid: str
    private_key: rsa.RSAPrivateKey
    jwk: dict[str, Any]


def generate_keypair(kid: str) -> KeyPair:
    """Create an RSA-2048 keypair and export the public key as a JWKS entry."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raw_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    raw_jwk["kid"] = kid
    raw_jwk["use"] = "sig"
    raw_jwk["alg"] = "RS256"
    return KeyPair(kid=kid, private_key=private_key, jwk=raw_jwk)


def sign_entra_token(
    keypair: KeyPair,
    *,
    sub: str = "user-sub-123",
    oid: str | None = "user-oid-456",
    tid: str | None = TENANT_ID,
    preferred_username: str | None = "alice@example.com",
    iss: str = ISSUER,
    aud: str = AUDIENCE,
    scp: str | None = "mcp.invoke",
    roles: list[str] | None = None,
    expires_in: int = 3600,
    include_kid: bool = True,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Sign a synthetic Entra ID v2 JWT with the supplied RSA keypair."""
    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": sub,
        "iss": iss,
        "aud": aud,
        "iat": now,
        "nbf": now - 5,
        "exp": now + expires_in,
    }
    if oid is not None:
        payload["oid"] = oid
    if tid is not None:
        payload["tid"] = tid
    if preferred_username is not None:
        payload["preferred_username"] = preferred_username
    if scp is not None:
        payload["scp"] = scp
    if roles is not None:
        payload["roles"] = roles
    if extra_claims:
        payload.update(extra_claims)

    headers: dict[str, Any] = {"kid": keypair.kid} if include_kid else {}
    return jwt.encode(payload, keypair.private_key, algorithm="RS256", headers=headers)


class MockJWKSServer:
    """In-memory mock JWKS HTTP endpoint backed by httpx.MockTransport."""

    def __init__(self, initial_keys: list[KeyPair]) -> None:
        self.keys: list[KeyPair] = list(initial_keys)
        self.requests: int = 0

    def _handler(self, _request: httpx.Request) -> httpx.Response:
        self.requests += 1
        return httpx.Response(
            200,
            json={"keys": [key.jwk for key in self.keys]},
        )

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self._handler))


@pytest.fixture(scope="session")
def primary_key() -> KeyPair:
    return generate_keypair("kid-primary")


@pytest.fixture(scope="session")
def rotated_key() -> KeyPair:
    return generate_keypair("kid-rotated")


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        service_name="entra-fastmcp-test",
        entra_tenant_id=TENANT_ID,
        entra_audience=AUDIENCE,
        entra_required_scopes="mcp.invoke",
    )
