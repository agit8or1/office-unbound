"""OIDC authorization-code + PKCE (S256) client, server side (BFF). Tokens never leave this process.

Validation of the ID token: RS256/ES256 signature via the issuer's JWKS, iss, aud, exp, nonce, azp.
Validation of a back-channel logout token (OpenID Connect Back-Channel Logout 1.0, 2.6): signature via the same JWKS, iss, aud, iat (and
exp when present), the back-channel logout event, sub and/or sid, no nonce, a fresh iat; the caller rejects a jti it has seen (sessions.Store).
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from urllib.parse import urlencode

import httpx
import jwt

from .config import Settings


class OIDCError(Exception):
    pass


ALGS = ["RS256", "ES256", "PS256"]
LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
LOGOUT_MAX_AGE = 120          # seconds: Keycloak sends the logout token the moment the session ends; an older one is refused
LOGOUT_TOKEN_MAX = 8192       # characters: a logout token is a few hundred; anything bigger is refused before it is parsed
JWKS_REFETCH_MIN = 30         # seconds between two key-set downloads for an unknown key id (the logout endpoint is public)


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def new_pkce() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(48))
    return verifier, _b64url(hashlib.sha256(verifier.encode()).digest())


class OIDC:
    def __init__(self, cfg: Settings, client: httpx.AsyncClient):
        self.cfg, self.http = cfg, client
        self._disc: dict | None = None
        self._jwks: dict[str, jwt.PyJWK] = {}
        self._jwks_at = 0.0

    async def discovery(self) -> dict:
        if self._disc is None:
            r = await self.http.get(self.cfg.issuer + "/.well-known/openid-configuration")
            r.raise_for_status()
            d = r.json()
            if d.get("issuer") != self.cfg.issuer:
                raise OIDCError("issuer mismatch in discovery document")
            self._disc = d
        return self._disc

    async def auth_url(self, state: str, nonce: str, challenge: str, kc_action: str | None = None) -> str:
        d = await self.discovery()
        q = {
            "response_type": "code", "client_id": self.cfg.client_id, "redirect_uri": self.cfg.base_url + "/auth/callback",
            "scope": "openid profile email", "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
        }
        if kc_action:   # Keycloak application-initiated action (change password, set up two-step); the caller passes a fixed value only
            q["kc_action"] = kc_action
        return d["authorization_endpoint"] + "?" + urlencode(q)

    async def _token(self, form: dict) -> dict:
        d = await self.discovery()
        r = await self.http.post(d["token_endpoint"], data=form, auth=(self.cfg.client_id, self.cfg.client_secret))
        if r.status_code != 200:
            raise OIDCError(f"token endpoint answered {r.status_code}")
        return r.json()

    async def exchange_code(self, code: str, verifier: str) -> dict:
        return await self._token({
            "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
            "redirect_uri": self.cfg.base_url + "/auth/callback"})

    async def refresh(self, refresh_token: str) -> dict:
        return await self._token({"grant_type": "refresh_token", "refresh_token": refresh_token})

    async def exchange_token(self, subject_token: str, audience: str, scope: str) -> dict:
        """Standard token exchange (RFC 8693, Keycloak 26 "standard token exchange"): the signed-in user's token for a short-lived access
        token with `audience` only, through the optional client scope `scope` (ADR-0023). No refresh token is asked for or kept."""
        return await self._token({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": subject_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token", "audience": audience, "scope": scope})

    async def _key(self, kid: str) -> jwt.PyJWK:
        stale = time.time() - self._jwks_at > 3600
        # an unknown key id fetches the key set again (key rotation), but at most every JWKS_REFETCH_MIN seconds: the back-channel logout
        # endpoint takes unauthenticated tokens, and made-up key ids must not turn it into a relay that hammers the sign-in service
        if stale or (kid not in self._jwks and time.time() - self._jwks_at > JWKS_REFETCH_MIN):
            d = await self.discovery()
            r = await self.http.get(d["jwks_uri"])
            r.raise_for_status()
            self._jwks = {k["kid"]: jwt.PyJWK(k) for k in r.json()["keys"] if k.get("use", "sig") == "sig" and "kid" in k}
            self._jwks_at = time.time()
        if kid not in self._jwks:
            raise OIDCError("unknown signing key")
        return self._jwks[kid]

    async def verify_id_token(self, id_token: str, nonce: str) -> dict:
        try:
            kid = jwt.get_unverified_header(id_token).get("kid", "")
            key = await self._key(kid)
            claims = jwt.decode(id_token, key.key, algorithms=ALGS, audience=self.cfg.client_id,
                                issuer=self.cfg.issuer, options={"require": ["exp", "iat", "iss", "aud", "sub"]}, leeway=30)
        except jwt.PyJWTError as e:
            raise OIDCError(f"invalid id_token: {type(e).__name__}") from e
        if claims.get("nonce") != nonce:
            raise OIDCError("nonce mismatch")
        if claims.get("azp", self.cfg.client_id) != self.cfg.client_id:
            raise OIDCError("azp mismatch")
        return claims

    async def verify_logout_token(self, token: str) -> dict:
        """A back-channel logout token from the sign-in service (OpenID Connect Back-Channel Logout 1.0, 2.6). Returns its claims; the
        caller must still refuse a jti it has already seen. Raises OIDCError for anything else, without saying which check failed to the
        sender (the reason goes to the log only)."""
        if not isinstance(token, str) or not token or len(token) > LOGOUT_TOKEN_MAX:
            raise OIDCError("logout token missing or too large")
        try:
            hdr = jwt.get_unverified_header(token)
            if hdr.get("alg") not in ALGS:
                raise OIDCError("logout token algorithm not allowed")
            key = await self._key(hdr.get("kid", ""))
            claims = jwt.decode(token, key.key, algorithms=ALGS, audience=self.cfg.client_id, issuer=self.cfg.issuer,
                                options={"require": ["iat", "iss", "aud", "jti"]}, leeway=30)
        except jwt.PyJWTError as e:
            raise OIDCError(f"invalid logout token: {type(e).__name__}") from e
        ev = claims.get("events")
        if not isinstance(ev, dict) or not isinstance(ev.get(LOGOUT_EVENT), dict):
            raise OIDCError("logout token without the back-channel logout event")
        if "nonce" in claims:                    # 2.4: a logout token never carries a nonce (refuses an ID token passed off as one)
            raise OIDCError("logout token carries a nonce")
        sub, sid = claims.get("sub"), claims.get("sid")
        if not ((isinstance(sub, str) and sub) or (isinstance(sid, str) and sid)):
            raise OIDCError("logout token names neither sub nor sid")
        if sub is not None and not isinstance(sub, str) or sid is not None and not isinstance(sid, str):
            raise OIDCError("logout token sub/sid are not strings")
        iat, now = claims.get("iat"), time.time()
        if not isinstance(iat, (int, float)) or iat > now + 30 or now - iat > LOGOUT_MAX_AGE:
            raise OIDCError("logout token is not fresh")
        if not isinstance(claims.get("jti"), str) or not claims["jti"] or len(claims["jti"]) > 256:
            raise OIDCError("logout token jti invalid")
        return claims

    async def logout_url(self, id_token: str | None) -> str:
        d = await self.discovery()
        q = {"client_id": self.cfg.client_id, "post_logout_redirect_uri": self.cfg.base_url + "/"}
        if id_token:
            q["id_token_hint"] = id_token
        return d["end_session_endpoint"] + "?" + urlencode(q)
