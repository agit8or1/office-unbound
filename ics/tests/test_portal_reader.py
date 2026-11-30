"""The portal dashboard's calendar (ADR-0023): the portal exchanges the signed-in person's token for a short-lived one with the webmail
audience (Keycloak standard token exchange through the optional client scope ou-mail-reader), and the groupware reader in the webmail
package (/web/ou-summary.php) reads that person's own mailbox with it. Here: the realm definition the ICS makes, the agent's in-place
reconcile of client scopes, and the reader script's read-only shape. The live chain was proven in the lab (docs/status/host-changes.md)."""
import json
import os
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.deploy import configure  # noqa: E402

PW = "Abcdefghijklmnop_qrstuv-0123456789"
ROOT = Path(__file__).resolve().parents[2]
READER = ROOT / "blueprints/build/grommunio-web/debian/ou-reader/ou-summary.php"


def _portal(clients):
    return next(x for x in clients if x["clientId"] == configure.PORTAL_CLIENT)


# ---------------------------------------------------------------- the realm definition
def test_the_portal_may_exchange_only_through_the_optional_reader_scope_and_only_with_mail():
    with_mail = _portal(configure.sso_clients("app.e2e.example", "mail.e2e.example", PW, PW))
    assert with_mail["attributes"]["standard.token.exchange.enabled"] == "true"
    assert configure.READER_SCOPE in with_mail["optionalClientScopes"] and configure.READER_SCOPE not in with_mail["defaultClientScopes"]
    # the portal's own protocol mappers never add the webmail audience: its login token cannot open a mailbox
    assert not any(m["protocolMapper"] == "oidc-audience-mapper" for m in with_mail["protocolMappers"])
    no_mail = _portal(configure.sso_clients("app.e2e.example", None, PW, None))
    assert "standard.token.exchange.enabled" not in no_mail["attributes"] and configure.READER_SCOPE not in no_mail["optionalClientScopes"]


def test_the_reader_scope_adds_the_webmail_audience_to_access_tokens_only():
    sc = configure.reader_scope()
    assert sc["name"] == "ou-mail-reader" and sc["protocol"] == "openid-connect"
    (m,) = sc["protocolMappers"]
    assert m["protocolMapper"] == "oidc-audience-mapper" and m["config"]["included.client.audience"] == configure.WEBMAIL_CLIENT
    assert m["config"]["access.token.claim"] == "true" and m["config"]["id.token.claim"] == "false"


def test_the_import_file_never_lists_client_scopes_the_reconcile_does():
    realm = configure.realm_json("e2e.example", PW, clients=configure.sso_clients("app.e2e.example", "mail.e2e.example", PW, PW))
    assert "clientScopes" not in json.loads(realm)          # an import listing client scopes would replace Keycloak's built-in ones
    rec = json.loads(configure.reconcile_json(realm, True))
    assert [s["name"] for s in rec["clientScopes"]] == ["ou-mail-reader"] and rec["clients"] == json.loads(realm)["clients"]
    assert configure.reconcile_json(realm, False) == realm


def test_the_agent_accepts_named_client_scopes_and_refuses_anything_else():
    ok = {"realm": "ou", "clients": [], "clientScopes": [configure.reader_scope()]}
    assert c.CHECKS["cfg.keycloak_realm"]({"realm_json": json.dumps(ok), "admin_password": PW}, {})
    for bad in ({"clientScopes": {}}, {"clientScopes": [{"name": "Bad Name"}]}, {"clientScopes": [{"name": "ok-scope", "protocolMappers": [{}]}]},
                {"clientScopes": [{"name": f"s-{i:02d}"} for i in range(21)]}):
        with pytest.raises(Reject):
            c.CHECKS["cfg.keycloak_realm"]({"realm_json": json.dumps({"realm": "ou", "clients": [], **bad}), "admin_password": PW}, {})


# ---------------------------------------------------------------- the in-place reconcile (agent 0.10.5)
class _FakeKc:
    """Keycloak admin REST as cfg.keycloak_realm uses it: clients, client scopes and their attachments."""

    def __init__(self, clients, scopes=()):
        self.clients = {x["clientId"]: {**x, "id": f"uuid-{x['clientId']}"} for x in clients}
        self.scopes = {s["name"]: {**s, "id": f"sc-{s['name']}"} for s in [{"name": n, "protocolMappers": []} for n in ("profile", "email")] + list(scopes)}
        self.attached = {(cid, k): set() for cid in self.clients for k in ("default", "optional")}
        self.calls = []

    def __call__(self, method, path, token=None, body=None, form=None, ok=(200, 201, 204)):
        self.calls.append((method, path))
        base = "/admin/realms/ou"
        if path.endswith("/token"):
            return {"access_token": "t"}
        if method == "GET" and path == base:
            return {"realm": "ou"}
        if method == "GET" and "/clients?clientId=" in path:
            cid = path.split("=", 1)[1]
            return [self.clients[cid]] if cid in self.clients else []
        if method == "POST" and path == f"{base}/clients":
            self.clients[body["clientId"]] = {**body, "id": f"uuid-{body['clientId']}"}
            self.attached.update({(body["clientId"], k): set() for k in ("default", "optional")})
            return None
        if method == "GET" and path == f"{base}/client-scopes":
            return list(self.scopes.values())
        if method == "POST" and path == f"{base}/client-scopes":
            assert body["name"] not in self.scopes
            self.scopes[body["name"]] = {**body, "id": f"sc-{body['name']}"}
            return None
        m = re.fullmatch(rf"{base}/client-scopes/sc-([a-z-]+)/protocol-mappers/models", path)
        if m:
            sc = self.scopes[m.group(1)]
            if method == "GET":
                return sc.get("protocolMappers", [])
            sc.setdefault("protocolMappers", []).append(body)
            return None
        m = re.fullmatch(rf"{base}/clients/uuid-([A-Za-z-]+)/(default|optional)-client-scopes(?:/sc-([a-z-]+))?", path)
        if m:
            cid, kind, sc = m.groups()
            if method == "GET":
                return [self.scopes[n] for n in self.attached[(cid, kind)]]
            self.attached[(cid, kind)].add(sc)
            return None
        if method == "PUT" and "/clients/uuid-" in path:
            cid = next(k for k, v in self.clients.items() if path.endswith("/" + v["id"]))
            self.clients[cid] = body
            return None
        if method == "GET":
            return []
        raise AssertionError(f"unexpected {method} {path}")


def _run(monkeypatch, kc, clients):
    monkeypatch.setattr(h, "_kc", kc)
    monkeypatch.setattr(h, "_kc_ready", lambda: None)
    p = {"realm_json": json.dumps({"realm": "ou", "clients": clients, "clientScopes": [configure.reader_scope()]}), "admin_password": PW}
    return h.keycloak_realm(c.CHECKS["cfg.keycloak_realm"](p, {}), None)


def test_the_reconcile_creates_the_reader_scope_once_and_attaches_it_to_the_portal_only(monkeypatch):
    clients = configure.sso_clients("app.e2e.example", "mail.e2e.example", PW, PW)
    kc = _FakeKc(clients + [{"clientId": "customer-made"}])
    done = _run(monkeypatch, kc, clients)
    assert done["scopes_created"] == ["ou-mail-reader"] and done["scopes_attached"] == ["ou-portal:optional:ou-mail-reader"]
    assert kc.attached[("ou-portal", "optional")] == {"ou-mail-reader"} and kc.attached[("ou-portal", "default")] == set()
    assert all(not v for (cid, _), v in kc.attached.items() if cid != "ou-portal")      # webmail, customer clients: nothing attached
    assert kc.clients["ou-portal"]["attributes"]["standard.token.exchange.enabled"] == "true"
    again = _run(monkeypatch, kc, clients)                                              # idempotent
    assert again["scopes_created"] == [] and again["scopes_attached"] == [] and again["scope_mappers_created"] == []
    assert not any(m == "DELETE" for m, _ in kc.calls)


def test_an_existing_scope_only_gains_its_missing_mapper(monkeypatch):
    clients = configure.sso_clients("app.e2e.example", "mail.e2e.example", PW, PW)
    kc = _FakeKc(clients, scopes=[{"name": "ou-mail-reader", "protocolMappers": [], "description": "kept as it is"}])
    done = _run(monkeypatch, kc, clients)
    assert done["scopes_created"] == [] and done["scope_mappers_created"] == ["ou-mail-reader/aud-ou-webmail"]
    assert kc.scopes["ou-mail-reader"]["description"] == "kept as it is"


# ---------------------------------------------------------------- the reader in the webmail package
def test_the_webmail_package_ships_the_reader():
    rules = (ROOT / "blueprints/build/grommunio-web/debian/rules").read_text()
    assert "install -m0644 debian/ou-reader/ou-summary.php $(APP)/ou-summary.php" in rules
    assert re.search(r"^ou_revision: ou(9|[1-9][0-9])\b", (ROOT / "blueprints/build/grommunio-web/recipe.yaml").read_text(), re.M)


def test_the_reader_is_read_only_and_logs_on_with_the_callers_token_only():
    src = READER.read_text()
    assert "mapi_logon_token($token)" in src and "Bearer" in src
    for forbidden in ("mapi_logon_zarafa", "mapi_savechanges", "mapi_folder_createmessage", "mapi_setprops", "mapi_message_setprops",
                      "mapi_folder_deletemessages", "mapi_message_submitmessage", "mapi_copyto", "setcookie", "session_start", "$_POST", "shell_exec",
                      "exec(", "system(", "passthru", "eval("):
        assert forbidden not in src, forbidden
    assert "REQUEST_METHOD" in src and "'GET'" in src                                    # anything but GET is refused
    assert "OU_MAX_WINDOW" in src and "Cache-Control: no-store" in src


def test_the_reader_offers_a_join_link_only_for_known_meeting_services_or_the_own_domain():
    src = READER.read_text()
    assert '"join_url" => $joins[$eid]' in src and '"join_url" => null' not in src
    hosts = re.search(r"const OU_MEETING_HOSTS = \[(.*?)\];", src, re.S).group(1)
    assert {"teams.microsoft.com", "zoom.us", "meet.google.com", "webex.com", "meet.jit.si"} <= set(re.findall(r"'([a-z0-9.\-]+)'", hosts))
    fn = src[src.index("function ou_join_url"):src.index("function ou_str")]
    assert "https://" in fn and "http://" not in fn                                    # https only
    assert "isset($parts['user'])" in fn and "'port'" in fn                            # no user@host, no other port
    assert "str_ends_with($host, '.' . $h)" in fn                                      # a suffix match on a dot boundary, never a substring
    assert re.search(r"^ou_revision: ou10\b", (ROOT / "blueprints/build/grommunio-web/recipe.yaml").read_text(), re.M)
