"""Node-side executor of cfg.chat_users (chatspec.py), dispatched by cfghelper (root, ou-rb-cfg@<rid>.service) after the request was validated
again. Matrix Authentication Service's own admin API on this VM's loopback, never its database:

  1. GET /.well-known/openid-configuration: the loopback service must be the deployment's MAS (issuer https://<mas_host>/); anything else
     (Keycloak listens on the same port on the identity VM) is refused BEFORE the client secret is sent.
  2. POST /oauth2/token, client credentials of the ICS's admin client (mas.yaml clients + policy.data.admin_clients), scope urn:mas:admin.
  3. the admin API has its own MAS listener, 127.0.0.1:8081 (templates/chat/mas.yaml, resource adminapi): nothing proxies that port, and the
     public listener (8080, behind the chat front) has no admin API at all; the front also refuses /api/admin/ (templates/chat/front.conf).
     Per person: GET /api/admin/v1/users/by-username/<u>; when missing, POST /api/admin/v1/users {username, displayname}: MAS creates the
     account and provisions it on Synapse, so the person can be found, invited and called before their first sign-in.
  cfg.chat_lock: the same steps 1-3, then for one person: lock (POST /users/<id>/lock, finish every active compat and OAuth 2.0 session, read
     the list again: none may remain), close (lock as above, then POST /users/<id>/deactivate) or unlock (only a locked, not closed account)."""
import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request

MAS_BASE = "http://127.0.0.1:8080"         # discovery and token endpoint (the public listener)
MAS_ADMIN_BASE = "http://127.0.0.1:8081"   # the admin API listener (loopback only, never proxied)
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # loopback only, never through a proxy


def _h():
    from . import cfghelper   # lazy: cfghelper imports this module
    return cfghelper


def failed_types():
    return (_h().Failed,)


def _call(method, path, headers=None, body=None, form=None, ok=(200,), base=None):
    h = _h()
    data, hdr = None, {"Accept": "application/json", **(headers or {})}
    if form is not None:
        data, hdr["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
    elif body is not None:
        data, hdr["Content-Type"] = json.dumps(body).encode(), "application/json"
    req = urllib.request.Request((base or MAS_BASE) + path, data=data, method=method, headers=hdr)
    try:
        with _OPENER.open(req, timeout=30) as r:   # noqa: S310 - fixed loopback URL
            code, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read() or b""
    except OSError as e:
        raise h.Failed(f"chat sign-in service {method} {path.split('?')[0]}: {type(e).__name__}") from None
    if code not in ok:
        raise h.Failed(f"chat sign-in service {method} {path.split('?')[0]} answered {code}")
    try:
        return code, (json.loads(raw) if raw else None)
    except ValueError:
        raise h.Failed(f"chat sign-in service {method} {path.split('?')[0]}: not JSON") from None


def _admin(p):
    """The admin API's Authorization header, after proving the loopback service is this deployment's MAS (nothing is sent otherwise)."""
    h = _h()
    _, disc = _call("GET", "/.well-known/openid-configuration")
    want = f"https://{p['mas_host']}/"
    if not isinstance(disc, dict) or disc.get("issuer") != want:
        raise h.Failed(f"the service on 127.0.0.1:8080 is not this deployment's chat sign-in service (issuer is not {want}); nothing was sent")
    basic = base64.b64encode(f"{p['client_id']}:{p['client_secret']}".encode()).decode()
    _, tok = _call("POST", "/oauth2/token", headers={"Authorization": "Basic " + basic},
                   form={"grant_type": "client_credentials", "scope": "urn:mas:admin"})
    token = (tok or {}).get("access_token")
    if not isinstance(token, str) or not token:
        raise h.Failed("the chat sign-in service gave no admin token")
    return {"Authorization": "Bearer " + token}


def chat_users(p, x):
    h = _h()
    auth = _admin(p)
    out = {"created": [], "existing": 0, "failed": []}
    for person in p["people"]:
        u = person["username"]
        code, found = _call("GET", "/api/admin/v1/users/by-username/" + urllib.parse.quote(u, safe=""), headers=auth, ok=(200, 404), base=MAS_ADMIN_BASE)
        if code == 200:
            fd = (found or {}).get("data") if isinstance(found, dict) else None
            fa = fd.get("attributes") if isinstance(fd, dict) and isinstance(fd.get("attributes"), dict) else {}
            if fa.get("deactivated_at"):   # a deleted person's closed chat account: never handed to someone new with the same user name
                out["failed"].append({"username": u, "status": 409, "reason": "this user name belonged to a deleted person whose chat account is closed"})
            else:
                out["existing"] += 1
            continue
        body = {"username": u}
        if person.get("display_name"):
            body["displayname"] = person["display_name"]
        code, res = _call("POST", "/api/admin/v1/users", headers=auth, body=body, ok=(200, 201, 400, 409), base=MAS_ADMIN_BASE)
        if code in (200, 201):
            out["created"].append(u)
        else:
            err = ""
            if isinstance(res, dict):
                errs = res.get("errors") or []
                err = str((errs[0] or {}).get("title", "")) if errs and isinstance(errs[0], dict) else str(res.get("error", ""))
            out["failed"].append({"username": u, "status": code, "reason": err[:200]})
    if out["failed"]:
        names = ", ".join(f["username"] for f in out["failed"][:10])
        raise h.Failed(f"chat accounts could not be created for: {names} ({len(out['created'])} created, {out['existing']} existed)")
    return out


SESSION_KINDS = ("compat-sessions", "oauth2-sessions")   # Element and other Matrix clients: compat (legacy login) and OAuth 2.0 sessions
MAX_PAGES = 50


def _active_sessions(auth, mid):
    """Every active session of one MAS user, cursor-paginated (a person with more than 100 sessions must not keep any)."""
    out = []
    for kind in SESSION_KINDS:
        after, seen = None, set()
        for _ in range(MAX_PAGES):
            q = {"filter[user]": mid, "filter[status]": "active", "page[first]": "100"}
            if after:
                q["page[after]"] = after
            _, res = _call("GET", f"/api/admin/v1/{kind}?" + urllib.parse.urlencode(q), headers=auth, base=MAS_ADMIN_BASE)
            data = (res or {}).get("data") or []
            new = [x["id"] for x in data if isinstance(x, dict) and isinstance(x.get("id"), str) and x["id"] not in seen]
            out += [(kind, i) for i in new]
            seen.update(new)
            if len(data) < 100 or not new:
                break
            after = new[-1]
    return out


def chat_lock(p, x):
    """mode lock: lock one person's chat account and finish every session they have (a phone or desktop chat app keeps a MAS session long
    after the person's Keycloak sign-in session is gone, so the Keycloak back-channel logout alone can miss it, PA-12). mode close (the person
    is deleted): the same, then the account is deactivated (irreversible, as the lab offboarding does), so a later person with the same user
    name never inherits it. mode unlock: gives a locked account back; a closed account is refused, an unlocked one is left alone."""
    h = _h()
    auth = _admin(p)
    u, mode = p["username"], p["mode"]
    code, res = _call("GET", "/api/admin/v1/users/by-username/" + urllib.parse.quote(u, safe=""), headers=auth, ok=(200, 404), base=MAS_ADMIN_BASE)
    if code == 404:
        return {"username": u, "user_known": False, "mode": mode, "sessions_ended": 0, "remaining_sessions": 0}
    d = (res or {}).get("data") or {}
    mid = d.get("id") if isinstance(d, dict) else None
    if not isinstance(mid, str) or not ULID_ID.fullmatch(mid):
        raise h.Failed("the chat sign-in service returned no valid user id")
    a = d.get("attributes") if isinstance(d.get("attributes"), dict) else {}
    locked, closed = bool(a.get("locked_at")), bool(a.get("deactivated_at"))
    if mode == "unlock":
        if closed:
            raise h.Failed("the chat account was closed when the person was deleted; it cannot be given back")
        if locked:
            _call("POST", f"/api/admin/v1/users/{mid}/unlock", headers=auth, base=MAS_ADMIN_BASE)
        return {"username": u, "user_known": True, "mode": mode, "was_locked": locked, "sessions_ended": 0, "remaining_sessions": None}
    if not locked and not closed:
        _call("POST", f"/api/admin/v1/users/{mid}/lock", headers=auth, base=MAS_ADMIN_BASE)
    ended = 0
    for kind, sid in _active_sessions(auth, mid):
        if not ULID_ID.fullmatch(sid):
            raise h.Failed("the chat sign-in service returned an invalid session id")
        _call("POST", f"/api/admin/v1/{kind}/{sid}/finish", headers=auth, ok=(200, 204, 404), base=MAS_ADMIN_BASE)
        ended += 1
    remaining = len(_active_sessions(auth, mid))
    if remaining:
        raise h.Failed(f"the chat account is locked but {remaining} session(s) are still active")
    if mode == "close" and not closed:
        _call("POST", f"/api/admin/v1/users/{mid}/deactivate", headers=auth, base=MAS_ADMIN_BASE)
    return {"username": u, "user_known": True, "mode": mode, "sessions_ended": ended, "remaining_sessions": 0}


ULID_ID = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")   # MAS ids (users, sessions) are ULIDs; only those reach a URL path

DISPATCH = {"cfg.chat_users": chat_users, "cfg.chat_lock": chat_lock}
