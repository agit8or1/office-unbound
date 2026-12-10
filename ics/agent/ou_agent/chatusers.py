"""Node-side executor of cfg.chat_users (chatspec.py), dispatched by cfghelper (root, ou-rb-cfg@<rid>.service) after the request was validated
again. Matrix Authentication Service's own admin API on this VM's loopback, never its database:

  1. GET /.well-known/openid-configuration: the loopback service must be the deployment's MAS (issuer https://<mas_host>/); anything else
     (Keycloak listens on the same port on the identity VM) is refused BEFORE the client secret is sent.
  2. POST /oauth2/token, client credentials of the ICS's admin client (mas.yaml clients + policy.data.admin_clients), scope urn:mas:admin.
  3. the admin API has its own MAS listener, 127.0.0.1:8081 (templates/chat/mas.yaml, resource adminapi): nothing proxies that port, and the
     public listener (8080, behind the chat front) has no admin API at all; the front also refuses /api/admin/ (templates/chat/front.conf).
     Per person: GET /api/admin/v1/users/by-username/<u>; when missing, POST /api/admin/v1/users {username, displayname}: MAS creates the
     account and provisions it on Synapse, so the person can be found, invited and called before their first sign-in."""
import base64
import json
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


def chat_users(p, x):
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
    auth = {"Authorization": "Bearer " + token}
    out = {"created": [], "existing": 0, "failed": []}
    for person in p["people"]:
        u = person["username"]
        code, _ = _call("GET", "/api/admin/v1/users/by-username/" + urllib.parse.quote(u, safe=""), headers=auth, ok=(200, 404), base=MAS_ADMIN_BASE)
        if code == 200:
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


DISPATCH = {"cfg.chat_users": chat_users}
