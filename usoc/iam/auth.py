"""Enterprise IAM: OIDC JWT verification (Okta/Entra/Keycloak via JWKS) with role claims. HS256 secret = dev only."""
from __future__ import annotations

import os

import jwt
from fastapi import Header, HTTPException


class JWTVerifier:
    def __init__(self, jwks_url=None, issuer=None, audience=None, dev_secret=None, role_claim="roles"):
        self.jwks = jwt.PyJWKClient(jwks_url) if jwks_url else None
        self.issuer, self.audience, self.secret, self.role_claim = issuer, audience, dev_secret, role_claim

    @classmethod
    def from_env(cls):
        return cls(
            os.environ.get("USOC_OIDC_JWKS_URL"),
            os.environ.get("USOC_OIDC_ISSUER"),
            os.environ.get("USOC_OIDC_AUDIENCE"),
            os.environ.get("USOC_DEV_JWT_SECRET"),
        )

    def verify(self, token: str) -> dict:
        opts = {"verify_aud": bool(self.audience), "verify_iss": bool(self.issuer)}
        kwargs = {"audience": self.audience, "issuer": self.issuer, "options": opts}
        if self.jwks:
            key = self.jwks.get_signing_key_from_jwt(token).key
            return jwt.decode(token, key, algorithms=["RS256", "ES256"], **kwargs)
        if self.secret:
            return jwt.decode(token, self.secret, algorithms=["HS256"], **kwargs)
        raise RuntimeError("no verifier configured")


def require_role(verifier: JWTVerifier, role: str):
    def dep(authorization: str = Header(default="")):
        if not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token")
        try:
            claims = verifier.verify(authorization.removeprefix("Bearer ").strip())
        except Exception:
            raise HTTPException(401, "invalid token")
        roles = claims.get(verifier.role_claim, [])
        if role not in roles:
            raise HTTPException(403, "insufficient role")
        return claims

    return dep
