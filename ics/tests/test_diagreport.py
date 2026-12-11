"""Diagnostic report (PA-81): a downloadable JSON for bug reports, redacted before it leaves the ICS. Seeded secrets must never appear."""
import json

from sqlalchemy import text

from ics.diagreport import redact

SECRETS = {
    "kv": "s3cr3tPassw0rd!x",
    "url": "Url-Pw-9f8e7d",
    "bearer": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl",
    "random": "Q7wErTy8uIoP2aSdF4gHjK6lZxC9vBnM",
    "pve": "0f9e8d7c-1234-5678-9abc-def012345678",
    "key": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
    "email": "alice.admin@example.org",
}
ERROR = {
    "message": f"login failed: password={SECRETS['kv']} for https://svc:{SECRETS['url']}@10.0.0.5/api",
    "headers": f"Authorization: Bearer {SECRETS['bearer']}",
    "detail": f"token {SECRETS['random']} rejected; PVEAPIToken=ics@pve!ou={SECRETS['pve']}; notify {SECRETS['email']}",
    "pem": f"-----BEGIN PRIVATE KEY-----\n{SECRETS['key']}\n-----END PRIVATE KEY-----",
    "client_secret": "plain-value-under-a-secret-key",
    "where": "/var/lib/office-unbound/golden-releases/ubuntu-24.04-20261123/manifest.json",
}


def _seed_failed_job(rt):
    with rt.session() as db:
        uid = db.execute(text("INSERT INTO users (username,password_hash,totp_secret_enc,role) VALUES ('dr-u','x','\\x00','admin') "
                              "ON CONFLICT (username) DO UPDATE SET role = 'admin' RETURNING id")).scalar()
        pid = db.execute(text("INSERT INTO plans (action,params,risk,status,requested_by) VALUES ('deployment.create','{}','low','approved',:u) RETURNING id"),
                         {"u": uid}).scalar()
        jid = db.execute(text("INSERT INTO jobs (plan_id,action,status,finished_at,error) VALUES (:p,'deployment.create','failed',now(),CAST(:e AS jsonb)) "
                              "RETURNING id"), {"p": pid, "e": json.dumps(ERROR)}).scalar()
        db.commit()
    return str(jid)


def test_redact_removes_seeded_secrets_and_keeps_useful_identifiers():
    out = json.dumps(redact({"error": ERROR, "id": "6f1c2a3b-1d2e-4f50-8a9b-0c1d2e3f4a5b",
                             "commit": "29d77cda76cccbf89456c75c6e3387bf1a3985e7", "digest": "sha256:" + "ab" * 32, "timeout_seconds": 30}))
    for name, sec in SECRETS.items():
        assert sec not in out, name
    assert "plain-value-under-a-secret-key" not in out
    for keep in ("6f1c2a3b-1d2e-4f50-8a9b-0c1d2e3f4a5b", "29d77cda76cccbf89456c75c6e3387bf1a3985e7", "ab" * 32,
                 "/var/lib/office-unbound/golden-releases/ubuntu-24.04-20261123/manifest.json", "login failed", '"timeout_seconds": 30'):
        assert keep in out, keep


def test_report_download_is_admin_only_redacted_and_audited(client, rt, mk_user, login):
    jid = _seed_failed_job(rt)
    assert client.get("/api/v1/system/diagnostic-report").status_code == 401
    op, _ = login(mk_user("dr-op", "operator"))
    assert op.get("/api/v1/system/diagnostic-report").status_code == 403
    c, _ = login(mk_user("dr-admin", "admin"))
    r = c.get("/api/v1/system/diagnostic-report")
    assert r.status_code == 200, r.text
    assert r.headers["content-disposition"].startswith('attachment; filename="office-unbound-diagnostics-')
    assert r.headers["cache-control"] == "no-store"
    body = r.text
    for name, sec in SECRETS.items():
        assert sec not in body, name
    d = json.loads(body)
    assert d["report"] == "office-unbound-diagnostic-report" and d["system"]["version"] and "kernel" in d["host"]
    job = next(j for j in d["failed_jobs"] if j["id"] == jid)
    assert "login failed" in job["error"] and "[redacted]" in job["error"]
    with rt.session() as db:
        n = db.execute(text("SELECT count(*) FROM audit_events WHERE action = 'system.diagnostic_report' AND actor_name = 'dr-admin'")).scalar()
    assert n == 1


def test_report_is_refused_for_a_customer_scoped_admin(client, rt, mk_user, login):
    u = mk_user("dr-scoped", "admin")
    with rt.session() as db:
        db.execute(text("UPDATE users SET all_customers = false WHERE username = 'dr-scoped'"))
        db.commit()
    c, _ = login(u)
    assert c.get("/api/v1/system/diagnostic-report").status_code == 404
