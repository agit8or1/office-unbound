"""Team chat deployed by the ICS (Synapse + MAS + Element Web behind the chat VM's TLS proxy, sign-in through the deployment's Keycloak):
the configuration the engine writes, generated from a real plan, without a node."""
import json
from pathlib import Path
import re

import pytest
import yaml
from cryptography.hazmat.primitives import serialization

from ics.deploy import configure
from ics.deploy.plan import generate_plan
from tests.test_deploy_plan import cap, inp, pinned

DOMAIN = "chat.example"
LAYOUT = [{"name": "id", "components": ["identity", "edge", "portal"]},
          {"name": "files", "components": ["files", "office", "chat"]},
          {"name": "mail", "components": ["groupware"]}]


@pytest.fixture()
def ctx(monkeypatch):
    store = {}

    def fake_secret(rt, dep, name, make=None):
        if name not in store:
            store[name] = (make or (lambda: "s3cret-" + name.replace(":", "-")))()
        return store[name]
    monkeypatch.setattr(configure, "secret", fake_secret)
    p = generate_plan(inp(profile="custom", users=20, domain=DOMAIN, custom_layout=LAYOUT), cap(3), pinned())
    assert p["errors"] == [], p["errors"]
    addr = {v["name"]: f"10.0.0.{i + 10}" for i, v in enumerate(p["vms"])}
    agent = type("A", (), {"address": staticmethod(lambda vm: addr[vm])})()
    c = type("C", (), {"plan": p, "rt": None, "deployment_id": "dep-1", "slug": "dep", "env": type("E", (), {"agent": agent})()})()
    c.store = store
    return c


def _vm(p, comp):
    return next(v["name"] for v in p["vms"] if comp in (v.get("components") or []))


def _files(rbs, volume):
    rb = next(r for r in rbs if r["runbook"] == "cfg.volume_files" and r["params"]["volume"] == volume)
    return {f["path"]: f for f in rb["params"]["files"]}


def test_chat_is_configured_like_the_lab_proved_it(ctx):
    vm = _vm(ctx.plan, "chat")
    rbs = configure.chat_runbooks(ctx, vm)
    kinds = [r["runbook"] for r in rbs]
    assert kinds.count("cfg.pg_db") == 2 and {r["params"]["database"] for r in rbs if r["runbook"] == "cfg.pg_db"} == {"synapse", "mas"}
    hs = yaml.safe_load(_files(rbs, "config")["homeserver.yaml"]["content"])
    assert hs["server_name"] == f"matrix.{DOMAIN}" and hs["report_stats"] is False
    assert hs["enable_registration"] is False and hs["password_config"]["enabled"] is False
    assert hs["listeners"] == [{"port": 8008, "bind_addresses": ["127.0.0.1"], "type": "http", "x_forwarded": True, "resources": [{"names": ["client"]}]}]
    assert hs["federation_domain_whitelist"] == [] and hs["trusted_key_servers"] == []
    assert hs["matrix_authentication_service"]["endpoint"] == "http://127.0.0.1:8080/"
    sk = _files(rbs, "config")["signing.key"]
    assert sk["mode"] == 0o600 and re.fullmatch(r"ed25519 a_[0-9a-f]{4} [A-Za-z0-9+/]{43}\n", sk["content"])
    mas = yaml.safe_load(_files(rbs, "masconfig")["config.yaml"]["content"])
    assert mas["passwords"]["enabled"] is False and mas["account"]["password_registration_enabled"] is False
    assert mas["matrix"]["secret"] == hs["matrix_authentication_service"]["secret"]
    assert mas["http"]["issuer"] == f"https://mas.{DOMAIN}/" and mas["http"]["listeners"][0]["binds"] == [{"address": "127.0.0.1:8080"}]
    serialization.load_pem_private_key(mas["secrets"]["keys"][0]["key"].encode(), password=None)
    assert re.fullmatch(r"[0-9a-f]{64}", mas["secrets"]["encryption"])
    prov = mas["upstream_oauth2"]["providers"][0]
    assert re.fullmatch(r"[0-7][0-9A-HJKMNP-TV-Z]{25}", prov["id"])
    assert prov["issuer"] == f"https://auth.{DOMAIN}/realms/{configure.REALM}" and prov["client_id"] == configure.MATRIX_CLIENT
    assert prov["on_backchannel_logout"] == "logout_all" and prov["pkce_method"] == "always"
    assert prov["claims_imports"]["skip_confirmation"] is True and prov["claims_imports"]["localpart"]["action"] == "require"
    assert "telemetry" not in mas and "sentry" not in _files(rbs, "masconfig")["config.yaml"]["content"]
    assert "BEGIN CERTIFICATE" in _files(rbs, "masconfig")["trust.crt"]["content"]
    front = _files(rbs, "front")["nginx.conf"]["content"]
    assert f"server_name matrix.{DOMAIN};" in front and f"server_name mas.{DOMAIN};" in front and "location /api/admin/ { return 403; }" in front
    el = json.loads(_files(rbs, "front")["config.json"]["content"])
    assert el["default_server_config"]["m.homeserver"]["base_url"] == f"https://matrix.{DOMAIN}" and el["disable_guests"] is True
    assert el["sso_redirect_options"] == {"immediate": True}          # no "Sign in" click: straight through MAS to the portal's Keycloak session
    # the suite's look (0.13.1): two custom themes from the shared tokens, the light one as the fallback; since 0.13.16 light/dark follows
    # the browser (use_system_theme on: Element's own light/dark themes); every colour literal and the registration switches kept
    themes = {t["name"]: t for t in el["setting_defaults"]["custom_themes"]}
    assert set(themes) == {"Office Unbound", "Office Unbound Dark"} and "default_theme" not in el
    assert el["setting_defaults"]["use_system_theme"] is True and el["setting_defaults"]["UIFeature.registration"] is False
    assert themes["Office Unbound Dark"]["is_dark"] and not themes["Office Unbound"]["is_dark"]
    assert all(re.fullmatch(r"#[0-9a-f]{6}", v) for t in themes.values() for v in [*t["colors"].values(), *t["compound"].values()])
    sites = {r["params"]["server_names"][0]: r["params"]["upstream"] for r in rbs if r["runbook"] == "cfg.nginx_site"}
    assert sites == {f"{h}.{DOMAIN}": "http://127.0.0.1:8070" for h in ("chat", "matrix", "mas")}
    assert not re.search(r"@[A-Z_]+@", front + json.dumps(hs) + json.dumps(mas))       # every template placeholder filled


def test_keycloak_gets_the_chat_client_with_back_channel_logout(ctx):
    rbs = configure.identity_runbooks(ctx, _vm(ctx.plan, "identity"))
    realm = json.loads(next(f["content"] for r in rbs if r["runbook"] == "cfg.volume_files" for f in r["params"]["files"] if f["path"].startswith("import/realm")))
    cl = next(c for c in realm["clients"] if c["clientId"] == configure.MATRIX_CLIENT)
    pid = configure.mas_provider_id(None, "dep-1")
    assert cl["redirectUris"] == [f"https://mas.{DOMAIN}/upstream/callback/{pid}"] and cl["publicClient"] is False
    assert cl["attributes"]["backchannel.logout.url"] == f"https://mas.{DOMAIN}/upstream/backchannel-logout/{pid}"
    assert cl["directAccessGrantsEnabled"] is False and cl["attributes"]["pkce.code.challenge.method"] == "S256"


def test_gateway_serves_and_certifies_the_chat_names(ctx):
    edge = _vm(ctx.plan, "edge")
    names = configure.edge_served_names(ctx.plan, edge, None)
    assert {f"{h}.{DOMAIN}" for h in ("chat", "matrix", "mas")} <= set(names)
    up = {r["params"]["server_names"][0]: r["params"] for r in configure.edge_runbooks(ctx, edge) if r["runbook"] == "cfg.nginx_site"}
    files_ip = ctx.env.agent.address(_vm(ctx.plan, "chat"))
    assert up[f"matrix.{DOMAIN}"]["upstream"] == f"https://{files_ip}:443" and up[f"matrix.{DOMAIN}"]["upstream_name"] == f"matrix.{DOMAIN}"


def test_no_chat_no_chat_client():
    p = generate_plan(inp(profile="custom", users=20, domain=DOMAIN, custom_layout=[LAYOUT[0], {"name": "files", "components": ["files", "office"]}]),
                      cap(3), pinned())
    assert configure.vm_of(p, "chat", None) is None
    assert not {f"matrix.{DOMAIN}"} & set(configure.edge_served_names(p, _vm(p, "edge"), None))


def test_audit_never_sees_chat_secrets(ctx):
    for r in configure.chat_runbooks(ctx, _vm(ctx.plan, "chat")):
        red = json.dumps(configure.redact(r["runbook"], r["params"]))
        for v in ctx.store.values():
            assert v not in red


def test_only_the_portal_and_chat_may_frame_chat_and_sign_in(ctx):
    front = _files(configure.chat_runbooks(ctx, _vm(ctx.plan, "chat")), "front")["nginx.conf"]["content"]
    fa = f"frame-ancestors 'self' https://chat.{DOMAIN} https://portal.{DOMAIN}"
    assert front.count(fa) == 2 and "X-Frame-Options SAMEORIGIN" not in front
    rbs = configure.identity_runbooks(ctx, _vm(ctx.plan, "identity"))
    realm = json.loads(next(f["content"] for r in rbs if r["runbook"] == "cfg.volume_files" for f in r["params"]["files"] if f["path"].startswith("import/realm")))
    csp = realm["browserSecurityHeaders"]["contentSecurityPolicy"]
    assert f"frame-ancestors 'self' https://chat.{DOMAIN} https://mas.{DOMAIN} https://portal.{DOMAIN};" in csp and "*" not in csp


def test_without_chat_keycloak_keeps_its_default_framing():
    assert "browserSecurityHeaders" not in json.loads(configure.realm_json(DOMAIN, "pw"))


def test_self_service_profile_only_with_a_writer_capable_agent(ctx, monkeypatch):
    vm = _vm(ctx.plan, "identity")

    def realm_of(rbs):
        return json.loads(next(f["content"] for r in rbs if r["runbook"] == "cfg.volume_files" for f in r["params"]["files"] if f["path"].startswith("import/realm")))
    old = configure.identity_runbooks(ctx, vm)                               # agent without the feature: unchanged, read-only directory
    ldap = realm_of(old)["components"]["org.keycloak.storage.UserStorageProvider"][0]["config"]
    assert ldap["editMode"] == ["READ_ONLY"] and "svc-bind" in ldap["bindDn"][0]
    assert "writer_password" not in next(r for r in old if r["runbook"] == "cfg.ldap_init")["params"]
    monkeypatch.setattr(configure, "agent_features", lambda c, v, rb: ["writer"] if rb == "cfg.ldap_init" else [])
    rbs = configure.identity_runbooks(ctx, vm)
    init = next(r for r in rbs if r["runbook"] == "cfg.ldap_init")["params"]
    realm = realm_of(rbs)
    prov = realm["components"]["org.keycloak.storage.UserStorageProvider"][0]
    assert prov["config"]["editMode"] == ["WRITABLE"] and prov["config"]["bindDn"][0].startswith("cn=svc-idp,")
    assert prov["config"]["bindCredential"] == [init["writer_password"]] and prov["config"]["usePasswordModifyExtendedOp"] == ["true"]
    maps = {m["name"]: m["config"] for m in prov["subComponents"]["org.keycloak.storage.ldap.mappers.LDAPStorageMapper"]}
    assert maps["email"]["read.only"] == ["true"] and maps["username"]["read.only"] == ["true"] and maps["first name"]["read.only"] == ["false"]
    assert {maps[k]["ldap.attribute"][0] for k in ("displayName", "phone", "mobile")} == {"displayName", "telephoneNumber", "mobile"}
    prof = json.loads(realm["components"]["org.keycloak.userprofile.UserProfileProvider"][0]["config"]["kc.user.profile.config"][0])
    edit = {a["name"]: a["permissions"]["edit"] for a in prof["attributes"]}
    assert edit["email"] == ["admin"] and edit["username"] == ["admin"] and edit["phone"] == ["admin", "user"] and "unmanagedAttributePolicy" not in prof
    assert set(configure.SELF_PROFILE.values()) <= set(__import__("ou_agent.cfghelper", fromlist=["x"]).LDAP_SELF_ATTRS)
    assert configure.redact("cfg.ldap_init", init)["writer_password"] == "[redacted]"


def test_every_check_of_a_chat_deployment_registers_as_a_probe_the_node_agent_runs(ctx, monkeypatch):
    """officeunbound8 job 8b19638e stopped at chat's health.verify: the chat checks were registered as probes the agent cannot run. chat-tls
    had no server_name (taken from the VM's A records; chat's names point at the gateway) and the agent refused it; matrix-versions and
    matrix-login-flows were plain `http` to the TLS port 443 and nginx answered 400. Every check of a real plan, through the real
    registration code, then through the agent's own probe validator."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
    from ou_agent import probespec
    from ics.deploy import executor
    p = ctx.plan
    got = []
    ctx.env.agent.local_probes = True
    ctx.env.agent.tls_trust = staticmethod(lambda node, port: pytest.fail("probed checks need no TLS trust discovery"))
    ctx.env.checks = type("K", (), {"register": staticmethod(lambda rt, c, host, trust, by, dep: got.append(c) or "id")})()
    ctx.created_by, ctx.resource, ctx.log = "test", (lambda *a, **k: None), (lambda *a, **k: None)
    monkeypatch.setattr(executor, "_node_for", lambda c, vm: "00000000-0000-0000-0000-0000000000" + str(10 + [v["name"] for v in p["vms"]].index(vm)))
    for vm, comp in sorted({(c["vm"], c["component"]) for c in p["checks"]}):
        ctx.step = {"target": vm, "params": {"component": comp}}
        executor.h_register_checks(ctx)
    probes = {c["name"]: c["config"]["probe"] for c in got if c["kind"] == "agent_probe"}
    for n, pr in probes.items():
        probespec.check({"probes": [pr]})        # raises Reject as the agent would
    pre = f"{_vm(p, 'chat')}-chat-"
    assert probes[pre + "chat-tls"] == {"name": pre + "chat-tls", "kind": "tls", "port": 443, "server_name": f"matrix.{DOMAIN}"}
    for n in ("matrix-versions", "matrix-login-flows"):
        assert probes[pre + n]["kind"] == "https" and probes[pre + n]["server_name"] == f"matrix.{DOMAIN}"
    # the names the probes verify are on the certificate of the VM that serves them
    certs = {}
    for c in got:
        if c["kind"] == "agent_probe" and c["config"]["probe"].get("server_name"):
            vm = next(x["vm"] for x in p["checks"] if x["name"] == c["name"])
            certs.setdefault(vm, set()).add(c["config"]["probe"]["server_name"])
    for vm, names in certs.items():
        tls = configure._tls(ctx, vm)["params"]["cert_pem"]
        from cryptography import x509
        san = set(x509.load_pem_x509_certificate(tls.encode()).extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
        assert names <= san, (vm, names - san)


def test_an_http_check_on_a_tls_port_says_so():
    """Plain HTTP to 443 is answered 400 by nginx: an http check on 443 must be marked tls (probed as https with the certificate verified)."""
    from ics.deploy.catalog import load_catalog
    bad = [(n, h.name) for n, c in load_catalog().components.items() for h in c.health_checks if h.kind == "http" and h.port == 443 and not h.tls]
    assert bad == []


def test_our_web_chat_is_a_static_mas_client_whose_consent_the_image_skips(ctx):
    """Owner 2026-12-01: opening Chat after signing in must not ask again. MAS 1.29 always shows "Continue to <client>?" when a session
    exists (authorization/mod.rs); Element registered itself dynamically, so the screen came every time. Element now uses one fixed static
    client whose only redirect is the deployment's own chat front, and the MAS image layer ou2 skips consent for exactly that id."""
    from pathlib import Path
    vm = _vm(ctx.plan, "chat")
    rbs = configure.chat_runbooks(ctx, vm)
    mas = yaml.safe_load(_files(rbs, "masconfig")["config.yaml"]["content"])
    assert mas["clients"][0] == {"client_id": configure.ELEMENT_WEB_CLIENT, "client_auth_method": "none", "redirect_uris": [f"https://chat.{DOMAIN}/?no_universal_links=true", f"https://chat.{DOMAIN}/"]}
    assert [c["client_id"] for c in mas["clients"]] == [configure.ELEMENT_WEB_CLIENT, configure.MAS_ADMIN_CLIENT]   # + the ICS admin client
    assert re.fullmatch(r"[0-7][0-9A-HJKMNP-TV-Z]{25}", configure.ELEMENT_WEB_CLIENT)          # a valid ULID (MAS static client ids are ULIDs)
    el = json.loads(_files(rbs, "front")["config.json"]["content"])
    assert el["oidc_static_clients"] == {f"https://mas.{DOMAIN}/": {"client_id": configure.ELEMENT_WEB_CLIENT}}
    assert f"https://mas.{DOMAIN}/" == mas["http"]["issuer"]                                    # Element looks the client up by the issuer
    layer = Path(__file__).resolve().parents[2] / "blueprints/build/oci/mas/layer-ou2"
    tpl = (layer / "consent.html").read_text()
    assert tpl.count(f'client.client_id == "{configure.ELEMENT_WEB_CLIENT}"') == 1 and tpl.count("client.client_id ==") == 1
    up = (layer / "consent.upstream.html").read_text()
    assert "{% else %}" in tpl and tpl.replace(tpl[tpl.index("  {#- Office Unbound"):tpl.index("  {% else %}\n") + len("  {% else %}\n")], "").replace("  {% endif %}\n{% endblock content %}", "{% endblock content %}") == up
    assert "@" not in "".join(ln for ln in _files(rbs, "masconfig")["config.yaml"]["content"].splitlines() if "@WEB_CLIENT_ID@" in ln or "@CHAT_HOST@" in ln)


def test_a_browser_check_runs_before_element_and_names_what_is_missing(ctx):
    """Owner 2026-12-01 (Edge, chat bubble and chat window): Element's 'does not support this browser' page names no reason. The chat front
    puts /ou/precheck.js in front of Element's bundle; it blocks only what Element's own check (1.12.35) would refuse and reports the
    missing feature names to /ou/browser-check (answered 204, read from the gateway's access log)."""
    from pathlib import Path
    vm = _vm(ctx.plan, "chat")
    rbs = configure.chat_runbooks(ctx, vm)
    files = _files(rbs, "front")
    js = files["ou/precheck.js"]["content"]
    assert files["ou/precheck.js"]["mode"] == 0o644 and js == (Path(configure.catalog_dir()) / "templates/chat/precheck.js").read_text()
    front = files["nginx.conf"]["content"]
    assert """sub_filter '<script src="bundles/' '<link rel="stylesheet" href="/ou/narrow.css"><script src="/ou/precheck.js"></script>""" \
           """<script src="/ou/calls.js" defer></script><script src="bundles/';""" in front   # precheck first, before Element's bundle
    assert files["ou/calls.js"]["mode"] == 0o644 and files["ou/calls.js"]["content"] == (Path(configure.catalog_dir()) / "templates/chat/calls.js").read_text()
    assert "location = /ou/browser-check { expires -1; return 204; }" in front
    assert "location = /ou/precheck.js { alias /ou-element/ou/precheck.js; expires -1; }" in front
    blocking = set(re.findall(r"\n  t\('([a-z-]+)', function \(\) \{[^\n]*\}\)\n", js)) | {"wasm"}
    element = {"wasm", "intlsegmenter", "promisewithresolvers", "promiseallsettled", "promiseprototypefinally", "regexpdotall",
               "objectfromentries", "securecontext", "crypto", "localstorage", "fetch", "resizeobserver", "urlsearchparams", "webaudio", "supports"}
    assert blocking <= element                                    # never refuses a browser Element itself would accept
    assert "t('wasm-run'" in js and "}, false)" in js             # diagnosis only
    assert "document.write('<plaintext" in js and "/ou/browser-check?missing=" in js and "ou_skip_check=1" in js
    # every blocking feature present: Element's own acceptance is recorded, so its layout-only CSS tests cannot block (owner, Edge, 2026-12-03)
    ok = js.index("if (!missing.length) {")
    assert js.index("localStorage.setItem('mx_accepts_unsupported_browser', 'true')") > ok
    assert js.index("localStorage.setItem('mx_accepts_unsupported_browser'") < js.index("var embedded = false")   # never when a feature is missing
    assert "innerHTML" not in js and "eval(" not in js            # text only, no markup or code from anywhere
    # the start page is rewritten (sub_filter) but nginx revalidates against the unchanged index.html on disk: a browser that cached the
    # page before the check kept getting 304 and never loaded it (owner's Edge, 2026-12-09). The start page has no validators.
    for loc in ("location = / { etag off; if_modified_since off; expires -1; try_files /index.html =404; }",
                "location = /index.html { etag off; if_modified_since off; expires -1; }"):
        assert loc in front, loc
    assert 'location = /index.html { add_header' not in front     # add_header here would drop the server's frame-ancestors/nosniff headers


def test_chat_goes_straight_to_the_suites_sign_in(ctx):
    """Owner 2026-12-01: no second sign-in for chat. Element skips its welcome page's "Sign in" button and goes straight to the sign-in
    service, which signs it in with the existing portal/Keycloak session (demo, Chromium, in the portal's bubble: no password asked)."""
    vm = _vm(ctx.plan, "chat")
    cfg = json.loads(_files(configure.chat_runbooks(ctx, vm), "front")["config.json"]["content"])
    assert cfg["sso_redirect_options"] == {"immediate": True}   # from templates/chat/element.json


def test_the_identity_confirm_fits_the_portals_chat_bubble(ctx):
    """Live 2026-12-01: in the portal's 400px chat bubble Element's "Confirm your digital identity" was cut off on the right (Element
    1.12.35: .mx_SetupEncryptionBody has a fixed 600px width, the recovery key box 448px, no narrow rule). The chat front serves
    /ou/narrow.css and links it into Element's page; it changes layout widths only."""
    from pathlib import Path
    files = _files(configure.chat_runbooks(ctx, _vm(ctx.plan, "chat")), "front")
    css = files["ou/narrow.css"]["content"]
    assert files["ou/narrow.css"]["mode"] == 0o644 and css == (Path(configure.catalog_dir()) / "templates/chat/narrow.css").read_text()
    front = files["nginx.conf"]["content"]
    assert '<link rel="stylesheet" href="/ou/narrow.css">' in front
    assert "location = /ou/narrow.css { alias /ou-element/ou/narrow.css; expires -1; }" in front
    rules = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    assert "@media (max-width: 640px)" in rules and "body .mx_SetupEncryptionBody { width: auto; max-width: 100%; }" in rules
    props = set(re.findall(r"([a-z-]+)\s*:", re.sub(r"@media[^{]*\{", "", rules)))
    assert props <= {"width", "max-width", "box-sizing"}          # layout only: nothing hidden, no colour, nothing about encryption


def test_chat_accounts_can_be_made_in_advance_and_the_first_sign_in_attaches_to_them(ctx):
    """Owner 2026-12-10: coworkers must be able to find and call someone who never opened chat. The ICS gets its own MAS admin client
    (client credentials only, no redirect, listed in policy.data.admin_clients; used by cfg.chat_users on the chat VM's loopback) with a
    per-deployment secret, and a person's first sign-in attaches to the account made for them, but only one not yet linked to this
    provider (`set`), so a linked account can never be taken over."""
    vm = _vm(ctx.plan, "chat")
    rbs = configure.chat_runbooks(ctx, vm)
    mas = yaml.safe_load(_files(rbs, "masconfig")["config.yaml"]["content"])
    admin = mas["clients"][1]
    assert admin["client_id"] == configure.MAS_ADMIN_CLIENT and admin["client_auth_method"] == "client_secret_basic"
    assert set(admin) == {"client_id", "client_auth_method", "client_secret"}                       # no redirect: client credentials only
    assert admin["client_secret"] == configure.mas_admin_secret(ctx.rt, ctx.deployment_id, None)
    assert re.fullmatch(r"[0-7][0-9A-HJKMNP-TV-Z]{25}", configure.MAS_ADMIN_CLIENT)
    assert mas["policy"]["data"]["admin_clients"] == [configure.MAS_ADMIN_CLIENT]
    local = mas["upstream_oauth2"]["providers"][0]["claims_imports"]["localpart"]
    assert local == {"action": "require", "template": "{{ user.preferred_username }}", "on_conflict": "set"}
    front = (Path(__file__).resolve().parents[2] / "blueprints/catalog/templates/chat/front.conf").read_text()
    assert "location /api/admin/ { return 403; }" in front                                             # the admin API never from outside
    hs = yaml.safe_load(_files(rbs, "config")["homeserver.yaml"]["content"])
    assert hs["user_directory"] == {"enabled": True, "search_all_users": True, "prefer_local_users": True}
