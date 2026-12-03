"""In-memory server-side sessions. The browser only holds an opaque random id (httpOnly __Host- cookie).

Restart = everyone is sent through SSO again (silent while the Keycloak session lives). Acceptable for a single-process portal;
a shared store (Redis/Postgres) is the upgrade path if the portal is ever scaled out.
"""
from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field

COOKIE = "__Host-ou_portal"
FLOW_COOKIE = "__Host-ou_portal_flow"


@dataclass
class Session:
    sid: str
    claims: dict
    id_token: str
    access_token: str
    refresh_token: str | None
    access_exp: float
    created: float
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    drive: dict | None = None
    notes: list | None = None          # Files notifications for the top bar, refreshed at most every NOTES_TTL seconds
    notes_at: float = 0.0
    reader_token: str | None = None    # the exchanged groupware-reader token (audience ou-webmail, ~5 min), never sent to the browser
    reader_exp: float = 0.0


@dataclass
class Flow:
    verifier: str
    nonce: str
    created: float
    next: str
    ip: str = ""


class Store:
    def __init__(self, ttl: int, max_sessions: int = 5000):
        self.ttl, self.max = ttl, max_sessions
        self.sessions: dict[str, Session] = {}
        self.flows: dict[str, Flow] = {}
        self.logout_jtis: dict[str, float] = {}   # jti of every back-channel logout token accepted -> when it may be forgotten

    def _gc(self) -> None:
        now = time.time()
        for k in [k for k, s in self.sessions.items() if now - s.created > self.ttl]:
            del self.sessions[k]
        for k in [k for k, f in self.flows.items() if now - f.created > 600]:
            del self.flows[k]

    FLOWS_PER_IP = 20      # in-flight sign-ins one source address may hold; its own oldest are evicted first
    FLOWS_MAX = 2000

    def new_flow(self, verifier: str, nonce: str, next_path: str, ip: str = "") -> str:
        """Review 3 L6: pending-auth state is bounded PER source address, so a /login flood evicts only the flooder's own flows.
        At the global cap the address holding the most flows loses its oldest one (never an arbitrary victim)."""
        self._gc()
        mine = [k for k, f in self.flows.items() if f.ip == ip]       # insertion order = oldest first
        while len(mine) >= self.FLOWS_PER_IP:
            self.flows.pop(mine.pop(0), None)
        if len(self.flows) >= self.FLOWS_MAX:
            counts: dict[str, int] = {}
            for f in reversed(list(self.flows.values())):   # ties: the most recent address pays, older sign-ins survive
                counts[f.ip] = counts.get(f.ip, 0) + 1
            worst = max(counts, key=counts.get)
            self.flows.pop(next(k for k, f in self.flows.items() if f.ip == worst))
        state = secrets.token_urlsafe(24)
        self.flows[state] = Flow(verifier, nonce, time.time(), next_path, ip)
        return state

    def pop_flow(self, state: str) -> Flow | None:
        f = self.flows.pop(state, None)
        return f if f and time.time() - f.created <= 600 else None

    def create(self, **kw) -> Session:
        self._gc()
        if len(self.sessions) >= self.max:
            self.sessions.pop(min(self.sessions, key=lambda k: self.sessions[k].created))
        s = Session(sid=secrets.token_urlsafe(32), created=time.time(), **kw)
        self.sessions[s.sid] = s
        return s

    def get(self, sid: str | None) -> Session | None:
        if not sid:
            return None
        s = self.sessions.get(sid)
        if s and time.time() - s.created > self.ttl:
            del self.sessions[sid]
            return None
        return s

    def drop(self, sid: str | None) -> None:
        if sid:
            self.sessions.pop(sid, None)

    def drop_others(self, sub: str | None, keep: str) -> int:
        """Every other portal session of the same person (ID-token `sub`), e.g. after "Sign out everywhere else": the sign-in service ends
        its sessions at once, but a portal session held a still-valid access token and stayed usable until it expired (up to ~5 minutes,
        measured on northstar-demo 2026-12-01). Returns how many were dropped."""
        if not sub:
            return 0
        gone = [k for k, s in self.sessions.items() if k != keep and s.claims.get("sub") == sub]
        for k in gone:
            del self.sessions[k]
        return len(gone)

    JTI_MAX = 10000

    def logout_seen(self, jti: str, keep_until: float) -> bool:
        """Replay protection for back-channel logout tokens: True when this jti was accepted before (refuse the token); otherwise it is
        remembered until `keep_until` (past the token's freshness window, after which the token is refused as stale anyway). Bounded: at
        the cap the entry that expires first is forgotten."""
        now = time.time()
        for k in [k for k, t in self.logout_jtis.items() if t < now]:
            del self.logout_jtis[k]
        if jti in self.logout_jtis:
            return True
        if len(self.logout_jtis) >= self.JTI_MAX:
            self.logout_jtis.pop(min(self.logout_jtis, key=self.logout_jtis.get))
        self.logout_jtis[jti] = keep_until
        return False

    def end_backchannel(self, sub: str | None, sid: str | None) -> int:
        """Back-channel logout: the sign-in service ended a person's session (they signed out in another app, an administrator ended it or
        locked the person, "Sign out everywhere else"). With `sid`: every portal session made from that sign-in session (the ID token's
        `sid`; when the token also names `sub`, it must match too). Without `sid`: every portal session of `sub`. Returns how many ended."""
        def hit(s: Session) -> bool:
            c = s.claims
            if sid:
                return c.get("sid") == sid and (not sub or c.get("sub") == sub)
            return bool(sub) and c.get("sub") == sub
        gone = [k for k, s in self.sessions.items() if hit(s)]
        for k in gone:
            del self.sessions[k]
        return len(gone)
