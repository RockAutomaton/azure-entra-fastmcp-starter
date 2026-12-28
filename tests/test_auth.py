"""Unit tests for Microsoft Entra ID JWT validation."""

from __future__ import annotations

import base64
import json

import pytest

from entra_fastmcp.auth import AuthError, EntraJWTValidator, ForbiddenError
from tests.conftest import (
    AUDIENCE,
    ISSUER,
    JWKS_URI,
    TENANT_ID,
    KeyPair,
    MockJWKSServer,
    generate_keypair,
    sign_entra_token,
)


def _make_validator(
    jwks_server: MockJWKSServer,
    *,
    required_scopes: frozenset[str] = frozenset(),
    required_roles: frozenset[str] = frozenset(),
    cache_ttl_seconds: int = 3600,
) -> EntraJWTValidator:
    return EntraJWTValidator(
        jwks_uri=JWKS_URI,
        issuer=ISSUER,
        audience=AUDIENCE,
        required_scopes=required_scopes,
        required_roles=required_roles,
        cache_ttl_seconds=cache_ttl_seconds,
        leeway_seconds=0,
        http_client=jwks_server.client(),
    )


async def test_valid_token_populates_claims(primary_key: KeyPair) -> None:
    server = MockJWKSServer([primary_key])
    validator = _make_validator(
        server,
        required_scopes=frozenset({"mcp.invoke"}),
        required_roles=frozenset({"Mcp.Reader"}),
    )
    token = sign_entra_token(
        primary_key,
        sub="sub-alice",
        oid="oid-alice",
        preferred_username="alice@example.com",
        scp="mcp.invoke other.scope",
        roles=["Mcp.Reader"],
    )

    claims = await validator.validate(token)

    assert claims.sub == "sub-alice"
    assert claims.oid == "oid-alice"
    assert claims.tid == TENANT_ID
    assert claims.preferred_username == "alice@example.com"
    assert claims.scopes == frozenset({"mcp.invoke", "other.scope"})
    assert claims.roles == frozenset({"Mcp.Reader"})
    assert server.requests == 1


async def test_expired_token_rejected(primary_key: KeyPair) -> None:
    validator = _make_validator(MockJWKSServer([primary_key]))
    token = sign_entra_token(primary_key, expires_in=-60)

    with pytest.raises(AuthError):
        await validator.validate(token)


async def test_wrong_audience_rejected(primary_key: KeyPair) -> None:
    validator = _make_validator(MockJWKSServer([primary_key]))
    token = sign_entra_token(primary_key, aud="api://wrong-audience")

    with pytest.raises(AuthError):
        await validator.validate(token)


async def test_wrong_issuer_rejected(primary_key: KeyPair) -> None:
    validator = _make_validator(MockJWKSServer([primary_key]))
    token = sign_entra_token(primary_key, iss="https://login.microsoftonline.com/other/v2.0")

    with pytest.raises(AuthError):
        await validator.validate(token)


async def test_bad_signature_rejected(primary_key: KeyPair) -> None:
    attacker_key = generate_keypair(primary_key.kid)
    validator = _make_validator(MockJWKSServer([primary_key]))
    token = sign_entra_token(attacker_key)

    with pytest.raises(AuthError):
        await validator.validate(token)


async def test_missing_kid_rejected(primary_key: KeyPair) -> None:
    validator = _make_validator(MockJWKSServer([primary_key]))
    token = sign_entra_token(primary_key, include_kid=False)

    with pytest.raises(AuthError, match="key identifier"):
        await validator.validate(token)


async def test_alg_none_rejected(primary_key: KeyPair) -> None:
    validator = _make_validator(MockJWKSServer([primary_key]))
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(
        b"="
    )
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": "attacker", "iss": ISSUER, "aud": AUDIENCE, "exp": 9999999999}).encode()
    ).rstrip(b"=")
    unsigned = f"{header.decode()}.{payload.decode()}."

    with pytest.raises(AuthError, match="algorithm"):
        await validator.validate(unsigned)


async def test_missing_required_scope_raises_forbidden(primary_key: KeyPair) -> None:
    validator = _make_validator(
        MockJWKSServer([primary_key]),
        required_scopes=frozenset({"mcp.admin"}),
    )
    token = sign_entra_token(primary_key, scp="mcp.invoke")

    with pytest.raises(ForbiddenError, match="scope"):
        await validator.validate(token)


async def test_missing_required_role_raises_forbidden(primary_key: KeyPair) -> None:
    validator = _make_validator(
        MockJWKSServer([primary_key]),
        required_roles=frozenset({"Mcp.Admin"}),
    )
    token = sign_entra_token(primary_key, roles=["Mcp.Reader"])

    with pytest.raises(ForbiddenError, match="role"):
        await validator.validate(token)


async def test_jwks_caching_and_key_rotation(primary_key: KeyPair, rotated_key: KeyPair) -> None:
    server = MockJWKSServer([primary_key])
    validator = _make_validator(server)

    token_one = sign_entra_token(primary_key, sub="user-1")
    token_two = sign_entra_token(primary_key, sub="user-2")
    assert (await validator.validate(token_one)).sub == "user-1"
    assert (await validator.validate(token_two)).sub == "user-2"
    assert server.requests == 1

    server.keys = [primary_key, rotated_key]
    token_rotated = sign_entra_token(rotated_key, sub="user-rotated")
    assert (await validator.validate(token_rotated)).sub == "user-rotated"
    assert server.requests == 2


async def test_multi_audience_accepted_and_unlisted_rejected(primary_key: KeyPair) -> None:
    validator = EntraJWTValidator(
        jwks_uri=JWKS_URI,
        issuer=ISSUER,
        audience=(AUDIENCE, "22222222-2222-2222-2222-222222222222"),
        leeway_seconds=0,
        http_client=MockJWKSServer([primary_key]).client(),
    )

    token_client_id = sign_entra_token(primary_key, aud="22222222-2222-2222-2222-222222222222")
    assert (await validator.validate(token_client_id)).sub == "user-sub-123"

    token_other = sign_entra_token(primary_key, aud="api://unlisted")
    with pytest.raises(AuthError):
        await validator.validate(token_other)


async def test_v1_issuer_toggle(primary_key: KeyPair) -> None:
    from entra_fastmcp.config import Settings

    v1_issuer = f"https://sts.windows.net/{TENANT_ID}/"
    v1_token = sign_entra_token(primary_key, iss=v1_issuer)

    strict_settings = Settings(entra_tenant_id=TENANT_ID, entra_audience=AUDIENCE)
    strict_validator = EntraJWTValidator(
        jwks_uri=JWKS_URI,
        issuer=strict_settings.effective_issuers,
        audience=strict_settings.audiences,
        leeway_seconds=0,
        http_client=MockJWKSServer([primary_key]).client(),
    )
    with pytest.raises(AuthError):
        await strict_validator.validate(v1_token)

    compat_settings = Settings(
        entra_tenant_id=TENANT_ID,
        entra_audience=f"{AUDIENCE},22222222-2222-2222-2222-222222222222",
        entra_allow_v1_issuer=True,
    )
    compat_validator = EntraJWTValidator(
        jwks_uri=JWKS_URI,
        issuer=compat_settings.effective_issuers,
        audience=compat_settings.audiences,
        leeway_seconds=0,
        http_client=MockJWKSServer([primary_key]).client(),
    )
    claims = await compat_validator.validate(v1_token)
    assert claims.sub == "user-sub-123"
