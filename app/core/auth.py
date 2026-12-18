"""Analyst authentication. Tokens are issued by the calling platform; this service only verifies them."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

import jwt


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class AuthSettings:
    issuer: str
    audience: str
    tenant_claim: str
    roles_claim: str
    jwks_url: str | None = None  # RS256/ES256 via the platform's JWKS endpoint
    hs256_secret: str | None = None  # shared secret injected from Secret Manager


@dataclass(frozen=True)
class Principal:
    analyst_id: str
    tenant_id: str
    roles: tuple[str, ...]
    token: str  # forwarded to the platform so its own RBAC decides incident access


@lru_cache(maxsize=8)
def _jwks(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True)


def verify_token(token: str, s: AuthSettings) -> Principal:
    try:
        if s.jwks_url:
            key, algorithms = _jwks(s.jwks_url).get_signing_key_from_jwt(token).key, ["RS256", "ES256"]
        elif s.hs256_secret:
            key, algorithms = s.hs256_secret, ["HS256"]
        else:
            raise AuthError("no token verification key configured")
        claims = jwt.decode(token, key, algorithms=algorithms, audience=s.audience, issuer=s.issuer,
                            options={"require": ["exp", "sub", "aud", "iss"]})
    except jwt.PyJWTError as e:
        raise AuthError("invalid token") from e
    tenant = claims.get(s.tenant_claim)
    if not isinstance(tenant, str) or not tenant:
        raise AuthError("token has no tenant")
    roles = claims.get(s.roles_claim) or []
    roles = (roles,) if isinstance(roles, str) else tuple(str(r) for r in roles)
    return Principal(analyst_id=str(claims["sub"]), tenant_id=tenant, roles=roles, token=token)
