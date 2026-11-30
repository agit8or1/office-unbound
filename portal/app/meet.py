"""Video meetings (Jitsi Meet on meet.<domain>): the portal issues the join token after its own sign-in, so a meeting needs no second login
and no separate token service. Prosody (authentication "token") verifies the HS256 signature with the deployment's shared secret
(ICS secret `meet-jwt-secret`); the token is valid for one room and two minutes (only the join uses it). People of the organisation are
moderators (they can admit guests from the lobby); guests join a running meeting without a token through the anonymous guest host."""
from __future__ import annotations

import re
import secrets
import time

import jwt

APP = "ou-meet"            # Prosody app_id, asap_accepted_issuers and asap_accepted_audiences (templates/meetings/prosody.cfg.lua)
TTL = 120
ROOM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}[a-z0-9]$")
_WORDS = "abcdefghjkmnpqrstuvwxyz23456789"


def room_name(raw: str | None) -> str | None:
    """A room from what a person typed or pasted: a bare name or a meeting link (https://meet.<domain>/<room>), lower case like Jitsi.
    None when it is not a valid room name (letters, digits and dashes, 4 to 64 characters)."""
    r = (raw or "").strip().rstrip("/")
    if "/" in r:
        r = r.rsplit("/", 1)[1].split("?", 1)[0].split("#", 1)[0]
    r = r.lower()
    return r if ROOM_RE.fullmatch(r) else None


def new_room() -> str:
    """An unguessable meeting name, easy to read aloud: three groups of four (about 59 bits)."""
    return "-".join("".join(secrets.choice(_WORDS) for _ in range(4)) for _ in range(3))


def join_token(secret: str, meet_host: str, room: str, claims: dict, now: float | None = None) -> str:
    """The join token for `room`: the person's name, address and id from their own sign-in, moderator rights."""
    if not ROOM_RE.fullmatch(room):
        raise ValueError("invalid room name")
    t = int(now if now is not None else time.time())
    user = {"id": str(claims.get("sub", "")), "name": str(claims.get("name") or claims.get("preferred_username") or ""),
            "email": str(claims.get("email") or ""), "moderator": True}
    return jwt.encode({"iss": APP, "aud": APP, "sub": meet_host, "room": room, "iat": t, "nbf": t - 10, "exp": t + TTL,
                       "context": {"user": user}}, secret, algorithm="HS256")
